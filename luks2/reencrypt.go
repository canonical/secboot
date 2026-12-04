// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2026 Canonical Ltd
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package luks2

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/snapcore/secboot"
	luks2 "github.com/snapcore/secboot/internal/luks2"
	"io"
	"os/exec"
)

// reencryptionImpl is an implementation of [secboot.Reencryption].
type reencryptionImpl struct {
	sourcePath   string
	dmActiveName string
}

func (r reencryptionImpl) Status() (*secboot.ReencryptionStatus, error) {
	status, err := luks2.ReadCryptsetupStatus(r.dmActiveName)
	if err != nil {
		return nil, fmt.Errorf("cannot get reencryption status: %w", err)
	}
	var reencStatus secboot.ReencryptionStatus
	switch status.Reencryption {
	case "in-progress":
		reencStatus = secboot.ReencryptionStatusInitialized
	case "":
		reencStatus = secboot.ReencryptionStatusNone
	default:
		return nil, fmt.Errorf("unkown reencryption status: %v", status.Reencryption)
	}
	return &reencStatus, nil
}

func (r reencryptionImpl) ActiveName() string {
	return r.dmActiveName
}

func (r reencryptionImpl) Initialize(ctx context.Context, unlockKeys map[string][]byte) error {
	view, err := newLuksView(ctx, r.sourcePath)
	if err != nil {
		return fmt.Errorf("cannot parse LUKS header: %w", err)
	}
	tokenNames, err := view.TokenNamesSortedByKeyslotId()
	if err != nil {
		return fmt.Errorf("cannot get sorted named tokens: %w", err)
	}

	if len(tokenNames) == 0 {
		return fmt.Errorf("cannot get any token name")
	}

	if len(unlockKeys) != len(tokenNames) {
		return fmt.Errorf("provided number of unlock keys (%v) does not match with tokens of the LUKS header (%v)",
			len(unlockKeys), len(tokenNames))
	}

	// Build the list of unlock keys in the right order
	var unlockKeysOrdered [][]byte
	for _, name := range tokenNames {
		unlockKey, ok := unlockKeys[name]
		if !ok {
			return fmt.Errorf("missing unlock key for token %q", name)
		}
		unlockKeysOrdered = append(unlockKeysOrdered, unlockKey)
	}

	return luks2.ReencryptInitialize(ctx, r.dmActiveName, unlockKeysOrdered)
}

// scanProgressLines reads from a pipe (stdout or stderr), line by line
// and reports cryptsetup progress events and error messages.
func scanProgressLines(pipe io.Reader, progressQueue chan<- secboot.ReencryptionProgressEvent, outputDone chan<- struct{}, isStderr bool) {
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		rawBytes := scanner.Bytes()
		if isStderr {
			// This comes from stderr of the child
			progressQueue <- secboot.ReencryptionProgressEvent{
				Type:  secboot.ReencryptionProgressRunning,
				Error: fmt.Errorf("stderr: %v", string(rawBytes))}
		} else {
			// This comes from stdout, we expect JSON format
			var details secboot.ReencryptionProgressDetails
			err := json.Unmarshal(rawBytes, &details)
			if err != nil {
				progressQueue <- secboot.ReencryptionProgressEvent{
					Type:  secboot.ReencryptionProgressRunning,
					Error: fmt.Errorf("cannot decode JSON: %w (%v)", err, string(rawBytes))}
			} else {
				progressQueue <- secboot.ReencryptionProgressEvent{
					Type:    secboot.ReencryptionProgressRunning,
					Details: details}
			}
		}
	}
	err := scanner.Err()
	if err != nil {
		progressQueue <- secboot.ReencryptionProgressEvent{
			Type:  secboot.ReencryptionProgressRunning,
			Error: err}
	}
	outputDone <- struct{}{}
}

// superviseReencryption reads from the child's stdout and stderr and
// collects progress data or error messages, until the child process
// terminates.
func superviseReencryption(cmd *exec.Cmd, stdoutPipe io.ReadCloser, stderrPipe io.ReadCloser, outChan chan<- secboot.ReencryptionProgressEvent) {
	outChan <- secboot.ReencryptionProgressEvent{Type: secboot.ReencryptionProgressStarted}

	// Read stdout and stderr concurrently
	outputDone := make(chan struct{}, 2)
	go scanProgressLines(stdoutPipe, outChan, outputDone, false)
	go scanProgressLines(stderrPipe, outChan, outputDone, true)

	// Wait for both readers to finish digesting the streams
	<-outputDone
	<-outputDone

	// Wait for the command to terminate and get the exit status
	err := cmd.Wait()
	if err != nil {
		outChan <- secboot.ReencryptionProgressEvent{Type: secboot.ReencryptionProgressError, Error: err}
	} else {
		outChan <- secboot.ReencryptionProgressEvent{Type: secboot.ReencryptionProgressCompleted}
	}
	close(outChan)
	close(outputDone)
}

func (r reencryptionImpl) Resume(ctx context.Context, unlockKey []byte) (<-chan secboot.ReencryptionProgressEvent, error) {
	outChan := make(chan secboot.ReencryptionProgressEvent)

	cmd, stdout, stderr, err := luks2.ReencryptResume(ctx, r.dmActiveName, unlockKey)
	if err != nil {
		return nil, err
	}

	go superviseReencryption(cmd, stdout, stderr, outChan)

	return outChan, nil
}
