BINARY       := ossan
BUILD_DIR    := .build
DEBUG_BIN    := $(BUILD_DIR)/debug/$(BINARY)
RELEASE_BIN  := $(BUILD_DIR)/release/$(BINARY)
ENTITLEMENTS := ossan.entitlements
XCODEPROJ    := ossan-macos.xcodeproj

# Override with your signing identity, e.g. make sign IDENTITY="Developer ID Application: ..."
IDENTITY     ?= -

.PHONY: all build release sign sign-release xcode xcode-build test clean run

all: sign

# --- SPM builds (command-line) ---

build:
	swift build

release:
	swift build -c release

sign: build
	codesign --force --sign "$(IDENTITY)" --entitlements $(ENTITLEMENTS) $(DEBUG_BIN)
	@echo "Signed: $(DEBUG_BIN)"

sign-release: release
	codesign --force --sign "$(IDENTITY)" --entitlements $(ENTITLEMENTS) $(RELEASE_BIN)
	@echo "Signed: $(RELEASE_BIN)"

run: sign
	sudo $(DEBUG_BIN)

# --- Xcode project ---

xcode:
	xcodegen generate
	@echo "Open $(XCODEPROJ) in Xcode, select your team in Signing & Capabilities, then build."

xcode-build:
	xcodebuild -project $(XCODEPROJ) -scheme $(BINARY) -configuration Debug build

test: sign
	sudo tests/run_tests.sh

# --- Housekeeping ---

clean:
	swift package clean
	xcodebuild -project $(XCODEPROJ) -scheme $(BINARY) clean 2>/dev/null || true
