help:
	# Usage:
	# make build                  Build companion tools (cmd/)
	# make list-packages          List Go packages (excluding cmd and tools)
	# make check                  Run all tests
	# make check PACKAGE="..." TEST="..."
	#                             Run tests of a specific package.
	#                             If TEST is given, it is passed to -check.f.
	#                             Otherwise, all tests of the package are executed.
	# Examples:
	#     make check
	#     make check PACKAGE=.   # same as PACKAGE=secboot
	#     make check PACKAGE=internal/luksview TEST=TestViewToken


# Disable optimization and inlining (to facilitate step-by-step debugging)
GCFLAGS = -gcflags "-N -l"

# Enable testBinary in order to allow execution of code that should not be released in production
LDFLAGS = -ldflags "-X github.com/snapcore/secboot/internal/testenv.testBinary=enabled"

ifeq ($(V),1)
  Q =
else
  Q = @
endif

# Check all vs a single package
ifeq ($(PACKAGE),)
check: check-all
else
# Default values for most packages
_PACKAGEDIR = $(PACKAGE)
_PACKAGEEXE = pkg.test
check: check-package
endif

# Specific tuning for package secboot
ifeq ($(PACKAGE),secboot)
_PACKAGEDIR = .
_PACKAGEEXE = secboot.test
else ifeq ($(PACKAGE),.)
_PACKAGEEXE = secboot.test
endif

# Add filtering if TEST is defined
ifeq ($(TEST),)
OPT_CHECKF = 
else
OPT_CHECKF = -check.f $(TEST)
endif

.PHONY: build check check-all check-package check-tpm2-simulator fmt list-packages FORCE
FORCE:

# Build command line programs
build: test_efi_fde_compat run_argon2 secboot-tool

%: cmd/%/main.go FORCE
	go build -o $@ $(GCFLAGS) ./cmd/$(@)

fmt:
	go fmt ./...

list-packages:
	go list ./... | sed -e "s;^github.com/snapcore/;;" -e "s;secboot/;;"

check-tpm2-simulator:
	@echo "Checking installed snap: tpm2-simulator"
	@snap list tpm2-simulator > /dev/null

check-all: check-tpm2-simulator
	./run-tests --with-mssim

# Compile test binaries
$(_PACKAGEDIR)/$(_PACKAGEEXE): FORCE
	$(Q)go test -cover -c -o $@ $(GCFLAGS) ./$(@D) -v $(LDFLAGS) -race -p 1

# Test execution targets:
# - Execution is done in the package directory, as 'testdata' is sought there.
# - For simplicity, we set always set USE_MSSIM=1, but most packages do not
#   need a TPM simulator.
# - Some tests rely on the executable name (eg: 'secboot.test')
check-package: $(_PACKAGEDIR)/$(_PACKAGEEXE) check-tpm2-simulator
	$(Q)cd $(_PACKAGEDIR) && USE_MSSIM=1 ./$(_PACKAGEEXE) -test.coverprofile=coverage.out -check.v $(OPT_CHECKF)
	# You may now view the coverage report by executing:"
	#     go tool cover -func=$(_PACKAGEDIR)/coverage.out"
	# or: go tool cover -html=$(_PACKAGEDIR)/coverage.out"
