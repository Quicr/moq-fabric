# This is just a convenience Makefile to avoid having to remember
# all the CMake commands and their arguments.

# Set CMAKE_GENERATOR in the environment to select how you build, e.g.:
#   CMAKE_GENERATOR=Ninja

BUILD_JOBS ?= 4
BUILD_DIR ?= build
CLANG_FORMAT = clang-format -i

# make release increments this component. major resets minor and bug; minor resets bug.
ifeq ($(BUMP),major)
RELEASE_BUMP := major
else ifeq ($(BUMP),minor)
RELEASE_BUMP := minor
else ifeq ($(BUMP),bug)
RELEASE_BUMP := bug
else ifeq ($(BUMP),)
RELEASE_BUMP := bug
else
RELEASE_BUMP := invalid
endif

PROJECTNAME := moq-fabric

.PHONY: all build build-prep clean cclean test cert format help release

# -----------------------------------------
# Help/other targets
# -----------------------------------------
.PHONY: help
help: Makefile
	@echo
	@echo " Choose a command run "$(PROJECTNAME)":"
	@echo
	@sed -n 's/^##//p' $< | column -t -s ':' |  sed -e 's/^/ /'

# -----------------------------------------
# Commands
# -----------------------------------------
all: build

build-prep: CMakeLists.txt
	cmake -S . -B${BUILD_DIR} -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_BUILD_TYPE=Release -DMOQ_FABRIC_BUILD_TESTS=ON -DMOQ_FABRIC_BUILD_EXAMPLES=ON

## build: Build the library, tests, and examples
build: build-prep
	cmake --build ${BUILD_DIR} -j ${BUILD_JOBS}

## test: Build and run the unit tests
test: build
	ctest --test-dir ${BUILD_DIR} --output-on-failure

## clean: cmake clean - soft clean
clean:
	cmake --build ${BUILD_DIR} --target clean

## cclean: Deep clean/wipe
cclean:
	rm -rf ${BUILD_DIR}

## cert: Create a development certificate and key in the build directory
cert:
	@mkdir -p ${BUILD_DIR}
	@echo "Creating a self-signed development certificate in ${BUILD_DIR}"
	@echo "ECDSA P-256, SHA-256, 365 days. For development and tests only."
	@openssl req -nodes -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -days 365 \
		-subj "/C=US/ST=CA/L=San Jose/O=Cisco/CN=test.m10x.org" \
		-keyout ${BUILD_DIR}/server-key.pem -out ${BUILD_DIR}/server-cert.pem
	@echo "Certificate: ${BUILD_DIR}/server-cert.pem"
	@echo "Private key: ${BUILD_DIR}/server-key.pem"

## format: Format c/c++ code
format:
	find include src test examples \( -iname "*.h" -o -iname "*.cc" \) -print0 | xargs -0 ${CLANG_FORMAT}

# Compile the official version, commit VERSION, and tag vMajor.Minor.Bug locally.
# The default increment is the bug number. BUMP=minor or BUMP=major selects another component.
# Other builds embed dev-<git commit>.
## release: Bump VERSION, build that version, commit it, and tag vMajor.Minor.Bug
release:
	@set -e; \
	if [ "$(RELEASE_BUMP)" = "invalid" ]; then \
		echo "release: BUMP must be major, minor, or bug"; \
		exit 1; \
	fi; \
	git rev-parse --is-inside-work-tree >/dev/null; \
	if ! git rev-parse --verify HEAD >/dev/null 2>&1; then \
		echo "release: the repository has no commits yet"; \
		exit 1; \
	fi; \
	dirty=$$(git status --porcelain --untracked-files=no); \
	if [ -n "$$dirty" ]; then \
		echo "release: tracked changes are present. Commit or stash them before releasing."; \
		exit 1; \
	fi; \
	version=$$(tr -d '[:space:]' < VERSION); \
	echo "$$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' || { \
		echo "release: VERSION must be major.minor.bug"; \
		exit 1; \
	}; \
	major=$$(printf '%s\n' "$$version" | cut -d. -f1); \
	minor=$$(printf '%s\n' "$$version" | cut -d. -f2); \
	bug=$$(printf '%s\n' "$$version" | cut -d. -f3); \
	if [ "$(RELEASE_BUMP)" = "major" ]; then \
		major=$$(expr "$$major" + 1); minor=0; bug=0; \
	elif [ "$(RELEASE_BUMP)" = "minor" ]; then \
		minor=$$(expr "$$minor" + 1); bug=0; \
	else \
		bug=$$(expr "$$bug" + 1); \
	fi; \
	new="$$major.$$minor.$$bug"; \
	if git rev-parse -q --verify "refs/tags/v$$new" >/dev/null; then \
		echo "release: tag v$$new already exists"; \
		exit 1; \
	fi; \
	printf '%s\n' "$$new" > VERSION; \
	export MOQ_FABRIC_RELEASE=1; \
	if ! $(MAKE) build; then \
		printf '%s\n' "$$version" > VERSION; \
		echo "release: build failed. VERSION is still $$version"; \
		exit 1; \
	fi; \
	git add -- VERSION; \
	git commit -m "Bump version to $$new" -- VERSION; \
	git tag -a "v$$new" -m "moq-fabric $$new"; \
	echo "Tagged v$$new"
