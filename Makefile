# Portus: build, test and run.
#
#   make                 build the server, the command-line client and the workbench
#   make test            check module boundaries, then run the end-to-end tests
#   make check-boundaries  prove each forbidden module dependency fails to compile
#   make check-reference test the reference server, then the Java client against it (python3)
#   make check-decoders  compare the frame parser with the decoder written from the spec alone (python3)
#   make check-session   check the dissector's capture script against a strict stand-in (python3)
#   make fuzz JAZZER=…   fuzz the frame parser, the server or the client with Jazzer
#   make run-server CONFIG=portus.conf     serve over TLS 1.3, as portus.conf describes
#   make check-config CONFIG=portus.conf   check the file and everything it names; serve nothing
#   make health CONFIG=portus.conf         is that server answering, with its own key?
#   make docker-image    build the container image (Dockerfile; needs Docker)
#   make docker-test     build it and check it as it runs (DockerTest; needs Docker)
#   make docker-scan     lint the Dockerfile, scan the image, list what is in it (build/docker-scan)
#   make keygen FILE=…   create a key for the TLS server or a client (prints its fingerprint)
#   make connect KEY=… HOST=… PORT=…   connect to a TLS server and list what the key may see
#   make run-workbench   the desktop workbench, with its own server on this machine
#                        (ARGS="--host=box.local:3443" to work against another machine)
#   make screenshots     retake the README's screenshots from the running workbench (needs a display)
#   make package         the app (.dmg on macOS) and the command-line tools, with their own Java (build/package)
#   make release LABEL=  packages built twice and compared, SHA256SUMS and an SBOM (build/release)
#   make clean
#
# Needs JDK 21 or newer. On macOS a JDK 21 is found automatically (/usr/libexec/java_home);
# elsewhere, or to choose another, set JAVA_HOME. The workbench's look and feel (FlatLaf) is
# downloaded into lib/ the first time it's needed.

BUILD_DIR := build
TESTS := $(shell find test -name '*.java' 2>/dev/null)

# Defaults for connect, e.g. make connect KEY=me.p12 HOST=192.168.1.23 PORT=3443
# (:= ignores any inherited environment variables; the command line still wins.)
HOST := 127.0.0.1
PORT := 3443
VERSION := 1.0.0
LABEL := preview

FLATLAF_VERSION := 3.5.4
FLATLAF_JAR := lib/flatlaf-$(FLATLAF_VERSION).jar
FLATLAF_URL := https://repo1.maven.org/maven2/com/formdev/flatlaf/$(FLATLAF_VERSION)/flatlaf-$(FLATLAF_VERSION).jar
# SHA-256 of flatlaf-3.5.4.jar. HTTPS protects the download, not the artifact; this pins the
# artifact. Matches the published $(FLATLAF_URL).sha256 (checked 2026-11-11).
FLATLAF_SHA256 := 3c34b6aeb2f170a954c4358647eb43b68b447a2c351ff311072f7157a5d4e2fe
FLATLAF_VERIFIED := $(BUILD_DIR)/.flatlaf-verified

UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
  # Java 21 when it is installed (a release needs it: tools/release/release.sh), else anything newer.
  JAVA_HOME ?= $(shell /usr/libexec/java_home -v 21 2>/dev/null || /usr/libexec/java_home -v 21+ 2>/dev/null)
  DOCK_FLAGS := -Xdock:name="Portus"
endif
JAVAC := $(if $(JAVA_HOME),$(JAVA_HOME)/bin/javac,javac)
# Outside macOS the JVM encodes file names with the locale's charset, and the server refuses to
# start unless that is UTF-8 (under a C locale it is ASCII and non-ASCII names can't exist).
# macOS always uses UTF-8 for file names.
ifneq ($(UNAME),Darwin)
  JAVA_LOCALE := LC_ALL=C.UTF-8
endif
JAVA := $(JAVA_LOCALE) $(if $(JAVA_HOME),$(JAVA_HOME)/bin/java,java)

# ---------------------------------------------------------------- modules
#
# Each module is compiled on its own, with only the modules it may depend on on its classpath,
# so a forbidden import is a compile error rather than a convention. This table is the
# architecture; check-boundaries proves it holds.
#
#   protocol   wire format and shared I/O helpers      depends on nothing
#   server     the file server                         protocol
#   cli        the command-line client                 protocol
#   workbench  the desktop client and inspector        protocol, server (it runs the bundled server)
#
# Only the workbench may use the JDK's desktop APIs (Swing, AWT, prefs, the compiler).
MODULES := protocol server cli workbench

DEPS_protocol  :=
DEPS_server    := protocol
DEPS_cli       := protocol
DEPS_workbench := protocol server

JDK_protocol   := --limit-modules java.base
JDK_server     := --limit-modules java.base
JDK_cli        := --limit-modules java.base
JDK_workbench  :=

LIBS_workbench := $(FLATLAF_JAR)
CHECKS_workbench := $(FLATLAF_VERIFIED)

# An empty classpath would fall back to the current directory, so a module with no
# dependencies gets this empty folder instead.
NOTHING := $(BUILD_DIR)/.nothing

empty :=
space := $(empty) $(empty)
comma := ,
cp_join = $(subst $(space),:,$(strip $(1)))
module_cp = $(or $(call cp_join,$(foreach d,$(DEPS_$(1)),$(BUILD_DIR)/$(d)) $(LIBS_$(1))),$(NOTHING))
module_javac = $(JAVAC) --release 21 $(JDK_$(1)) -sourcepath $(1)/src -cp $(call module_cp,$(1))
module_sources = $(shell find $(1)/src -name '*.java')

ALL_MODULES_CP := $(call cp_join,$(foreach m,$(MODULES),$(BUILD_DIR)/$(m)))

.PHONY: all test tests package check-boundaries check-decoders check-session check-reference fuzz verify-audit keygen connect run-server check-config health docker-image docker-test docker-scan run-workbench screenshots release clean

all: $(foreach m,$(MODULES),$(BUILD_DIR)/$(m)/.built)

$(NOTHING):
	@mkdir -p $@

# A module is rebuilt from scratch, so a class deleted or moved elsewhere can't linger in its
# output and satisfy another module's compile.
.SECONDEXPANSION:
$(BUILD_DIR)/%/.built: $$(call module_sources,$$*) $$(foreach d,$$(DEPS_$$*),$(BUILD_DIR)/$$(d)/.built) $$(LIBS_$$*) $$(CHECKS_$$*) | $(NOTHING)
	@rm -rf $(BUILD_DIR)/$* && mkdir -p $(BUILD_DIR)/$*
	$(call module_javac,$*) -d $(BUILD_DIR)/$* $(call module_sources,$*)
	@touch $@

# Downloaded to a temporary name and moved into place only if the checksum matches.
$(FLATLAF_JAR):
	@mkdir -p lib
	curl -fsSL -o $@.download $(FLATLAF_URL)
	@echo "$(FLATLAF_SHA256)  $@.download" | shasum -a 256 -c - >/dev/null 2>&1 \
	  || { echo "FlatLaf checksum mismatch: $(FLATLAF_URL) is not the pinned artifact" >&2; rm -f $@.download; exit 1; }
	@mv $@.download $@

# A jar already in lib/ (copied in by hand, or from an older checkout) is checked too.
$(FLATLAF_VERIFIED): $(FLATLAF_JAR)
	@mkdir -p $(BUILD_DIR)
	@echo "$(FLATLAF_SHA256)  $(FLATLAF_JAR)" | shasum -a 256 -c - >/dev/null 2>&1 \
	  || { echo "FlatLaf checksum mismatch: $(FLATLAF_JAR) is not the pinned artifact; delete it and run make again" >&2; exit 1; }
	@touch $@

# ---------------------------------------------------------------- boundary check
#
# For every forbidden edge, a one-line probe that names a class from the other module is
# compiled exactly as the module itself is; it must be refused. Each module also gets a probe
# naming a class it may use, which must compile, so a probe can't pass by being broken.
#
#   module : class : expected
BOUNDARY_PROBES := \
  protocol:portus.protocol.Frames:compiles \
  protocol:portus.server.Server:refused \
  protocol:portus.cli.Cli:refused \
  protocol:portus.workbench.WorkbenchApp:refused \
  protocol:javax.swing.JComponent:refused \
  server:portus.protocol.Frames:compiles \
  server:portus.cli.Cli:refused \
  server:portus.workbench.WorkbenchApp:refused \
  server:javax.swing.JComponent:refused \
  cli:portus.protocol.Frames:compiles \
  cli:portus.server.Server:refused \
  cli:portus.workbench.WorkbenchApp:refused \
  cli:javax.swing.JComponent:refused \
  workbench:portus.server.Server:compiles \
  workbench:javax.swing.JComponent:compiles \
  workbench:portus.cli.Cli:refused

PROBE_DIR := $(BUILD_DIR)/probe

define run_probe
	@m=$(word 1,$(subst :, ,$(1))); c=$(word 2,$(subst :, ,$(1))); want=$(word 3,$(subst :, ,$(1))); \
	 dir=$(PROBE_DIR)/$$m; rm -rf $$dir; mkdir -p $$dir/src/portus/probe $$dir/out; \
	 printf 'package portus.probe;\nclass Probe { %s ref; }\n' "$$c" > $$dir/src/portus/probe/Probe.java; \
	 if $(call module_javac,$(word 1,$(subst :, ,$(1)))) -d $$dir/out $$dir/src/portus/probe/Probe.java >/dev/null 2>&1; \
	 then got=compiles; else got=refused; fi; \
	 if [ "$$got" = "$$want" ]; then printf '  ok    %-10s -> %-36s %s\n' $$m $$c $$got; \
	 else printf '  FAIL  %-10s -> %-36s %s, expected %s\n' $$m $$c $$got $$want; exit 1; fi

endef

check-boundaries: all
	$(foreach p,$(BOUNDARY_PROBES),$(call run_probe,$(p)))
	@rm -rf $(PROBE_DIR)

# ---------------------------------------------------------------- tests and running

# The test classes, compiled against every module. Each test class runs in its own JVM.
TEST_BUILT := $(BUILD_DIR)/test/.built
TEST_CP := $(BUILD_DIR)/test:$(ALL_MODULES_CP):$(FLATLAF_JAR)
TEST_CLASSES := ServerStartTest ProtocolTest TlsTest AuthorizationTest DaemonTest CliTest \
  ReferenceServerTest WorkbenchEngineTest WorkbenchTextTest ThemeContrastTest WindowsRulesTest \
  RsaAttacksTest SharingTest

tests: $(TEST_BUILT)
$(TEST_BUILT): $(TESTS) all
	@rm -rf $(BUILD_DIR)/test && mkdir -p $(BUILD_DIR)/test
	$(JAVAC) --release 21 -d $(BUILD_DIR)/test -cp $(ALL_MODULES_CP):$(FLATLAF_JAR) $(TESTS)
	@touch $@

test: check-boundaries $(TEST_BUILT)
	@for t in $(TEST_CLASSES); do echo; echo "== $$t"; $(JAVA) -cp $(TEST_CP) portus.$$t || exit 1; done
	@echo; echo "== Fuzz targets, smoke runs (seeds and seeded mutations; make fuzz fuzzes)"
	@$(JAVA) -cp $(TEST_CP) portus.ServerStateFuzzer 300 1
	@$(JAVA) -cp $(TEST_CP) portus.ClientReplyFuzzer 30000 1

# The Java frame parser against a decoder written from docs/protocol.md alone
# (tools/second-decoder): both read the same generated inputs and must print the same verdicts.
# Needs python3. COUNT and SEED choose the inputs.
COUNT := 200000
SEED := 1
DECODERS := $(BUILD_DIR)/decoders
check-decoders: $(TEST_BUILT)
	@mkdir -p $(DECODERS)
	@python3 tools/second-decoder/generate.py docs/protocol.md $(COUNT) $(SEED) > $(DECODERS)/inputs.txt
	@python3 tools/second-decoder/decoder.py < $(DECODERS)/inputs.txt > $(DECODERS)/python.txt
	@$(JAVA) -cp $(BUILD_DIR)/test:$(BUILD_DIR)/protocol portus.FrameDescribe < $(DECODERS)/inputs.txt > $(DECODERS)/java.txt
	@paste -d'|' $(DECODERS)/inputs.txt $(DECODERS)/java.txt $(DECODERS)/python.txt \
	  | awk -F'|' '$$2 != $$3 { n++; if (n <= 10) print "  input " $$1 "\n    java:   " $$2 "\n    python: " $$3 } \
	      END { printf "%d inputs, %d disagreements\n", NR, n; exit n > 0 }'

# Coverage-guided fuzzing with Jazzer, which is not bundled:
#   make fuzz JAZZER=/path/to/jazzer [TARGET=FrameParserFuzzer|ServerStateFuzzer|ClientReplyFuzzer]
# FrameParserFuzzer: the frame parser alone. ServerStateFuzzer: a real server inside TLS, driven
# through uploads, downloads, resumes and broken sequences (slow: tens of inputs a second).
# ClientReplyFuzzer: the client reading whatever a server sends. Findings and each target's
# corpus are kept in build/fuzz. FUZZ_ARGS are passed through (libFuzzer flags). FUZZ_DIR names
# a memory-backed folder for ServerStateFuzzer's server (a RAM disk on macOS; /dev/shm is used
# on Linux without asking); the target prints the folder it uses when it starts.
FUZZ_ARGS := -max_total_time=300
TARGET := FrameParserFuzzer
fuzz: $(TEST_BUILT)
	@test -n "$(JAZZER)" || { echo "set JAZZER to the jazzer launcher, e.g. make fuzz JAZZER=~/jazzer/jazzer" >&2; exit 1; }
	@mkdir -p $(BUILD_DIR)/fuzz/corpus-$(TARGET)
	@if [ "$(TARGET)" != FrameParserFuzzer ]; then \
	  $(JAVA) -cp $(BUILD_DIR)/test:$(BUILD_DIR)/protocol:$(BUILD_DIR)/server portus.$(TARGET) --write-seeds $(BUILD_DIR)/fuzz/corpus-$(TARGET); fi
	@# Absolute paths built and quoted in the shell, so a folder with a space in its name works.
	@# A leading ~ is the home folder: zsh leaves it unexpanded in JAZZER=~/…
	root="$$(pwd)"; \
	jazzer='$(JAZZER)'; case "$$jazzer" in /*) ;; "~/"*) jazzer="$$HOME/$${jazzer#\~/}" ;; *) jazzer="$$root/$$jazzer" ;; esac; \
	fuzzdir='$(FUZZ_DIR)'; case "$$fuzzdir" in ""|/*) ;; "~/"*) fuzzdir="$$HOME/$${fuzzdir#\~/}" ;; *) fuzzdir="$$root/$$fuzzdir" ;; esac; \
	set -- --cp="$$root/$(BUILD_DIR)/test:$$root/$(BUILD_DIR)/protocol:$$root/$(BUILD_DIR)/server" \
	  --target_class=portus.$(TARGET) --instrumentation_includes='portus.**'; \
	if [ -n "$$fuzzdir" ]; then set -- "$$@" --jvm_args="-Dportus.fuzz.dir=$$fuzzdir"; fi; \
	cd $(BUILD_DIR)/fuzz && "$$jazzer" "$$@" $(FUZZ_ARGS) corpus-$(TARGET)

# The reference server's own tests (its author's client, section 11 byte for byte), then the
# Java client against it. Needs python3; the TLS parts need openssl. make test runs the second.
check-reference: $(TEST_BUILT)
	@python3 tools/reference-server/test_server.py
	@$(JAVA) -cp $(TEST_CP) portus.ReferenceServerTest

# tools/wireshark/session.py against a stand-in server that fails it if a request is sent
# before the last response was read in full. Needs python3; takes about ten seconds.
check-session:
	@python3 tools/wireshark/test_session.py

CONFIG := portus.conf
IMAGE := portus-server:test

docker-image:
	docker build --pull -t $(IMAGE) .

# Builds the image itself (DockerTest's first step) and runs it with what compose.yaml asks for.
docker-test: $(TEST_BUILT)
	$(JAVA) -Dportus.image=$(IMAGE) -cp $(TEST_CP) portus.DockerTest

# Third-party checks, run from their own images: hadolint (the Dockerfile), syft (an SBOM: what
# the image holds) and Trivy (known vulnerabilities). The evidence is written first and the Trivy
# check (HIGH or CRITICAL findings that have a fix, ADR-0005) runs last, so a failing check still
# leaves the SBOM. Trivy's databases (about 1 GB) are kept in a Docker volume between runs.
# Each day's run has its own folder; a second run the same day replaces the first.
EVIDENCE_DOCKER ?= $(BUILD_DIR)/docker-scan/$(shell date +%Y-%m-%d)
TRIVY := docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v portus-trivy-cache:/root/.cache \
	  aquasec/trivy image --no-progress
docker-scan: docker-image
	@mkdir -p $(EVIDENCE_DOCKER)
	docker run --rm -i hadolint/hadolint < Dockerfile > $(EVIDENCE_DOCKER)/hadolint.txt; \
	  status=$$?; cat $(EVIDENCE_DOCKER)/hadolint.txt; exit $$status
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft $(IMAGE) -o spdx-json \
	  > $(EVIDENCE_DOCKER)/sbom.spdx.json
	docker image inspect --format '{{.Id}} {{.Size}}' $(IMAGE) | tee $(EVIDENCE_DOCKER)/image.txt
	@echo "evidence: $(EVIDENCE_DOCKER)"
	$(TRIVY) $(IMAGE) > $(EVIDENCE_DOCKER)/trivy-all.txt
	$(TRIVY) --skip-db-update --skip-java-db-update --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
	  $(IMAGE) > $(EVIDENCE_DOCKER)/trivy.txt; status=$$?; cat $(EVIDENCE_DOCKER)/trivy.txt; exit $$status

run-server: all
	$(JAVA) -cp $(BUILD_DIR)/protocol:$(BUILD_DIR)/server portus.server.Server --config=$(CONFIG) $(ARGS)

check-config: all
	@$(JAVA) -cp $(BUILD_DIR)/protocol:$(BUILD_DIR)/server portus.server.Server --config=$(CONFIG) --check-config

health: all
	@$(JAVA) -cp $(BUILD_DIR)/protocol:$(BUILD_DIR)/server portus.server.Server --config=$(CONFIG) --health

# make verify-audit FILE=audit.log [HASH=… | ANCHORS=file]   check the audit log's chain, and against
#   the last hash noted earlier or the anchor file named by audit-anchor
verify-audit: all
	@test -n "$(FILE)" || { echo "usage: make verify-audit FILE=path/to/audit.log [HASH=last-hash]" >&2; exit 1; }
	@$(JAVA) -cp $(BUILD_DIR)/protocol:$(BUILD_DIR)/server portus.server.AuditLog verify "$(FILE)" $(HASH) $(if $(ANCHORS),--anchors=$(ANCHORS))

# make keygen FILE=server.p12 [NAME=server]     create a key (asks for a passphrase, prints the fingerprint)
keygen: all
	@test -n "$(FILE)" || { echo "usage: make keygen FILE=path/to/key.p12 [NAME=name]" >&2; exit 1; }
	@$(JAVA) -cp $(BUILD_DIR)/protocol portus.protocol.tls.Keygen "$(FILE)" $(NAME)

# make connect KEY=me.p12 HOST=box.local PORT=3443 [CMD="ls my-files"]   the command-line client: with CMD it runs
#   that command and exits; without, it reads commands (shares, ls, get, put, rm, mv, jobs, wait, quit)
connect: all
	@$(JAVA) -cp $(BUILD_DIR)/protocol:$(BUILD_DIR)/cli portus.cli.Cli --key="$(KEY)" $(ARGS) $(HOST) $(PORT) $(CMD)

# The README's screenshots, from the running workbench (needs a display). It runs in an empty
# folder with sample files, and puts the workbench's saved settings back when it is done.
SHOTS_DIR := $(BUILD_DIR)/screenshots
screenshots: $(TEST_BUILT)
	@rm -rf $(SHOTS_DIR) && mkdir -p $(SHOTS_DIR)
	@# Absolute paths built and quoted in the shell, so a folder with a space in its name works.
	root="$$(pwd)"; cp="$$root/$(BUILD_DIR)/test"; \
	for m in $(MODULES); do cp="$$cp:$$root/$(BUILD_DIR)/$$m"; done; \
	cd $(SHOTS_DIR) && $(JAVA) $(DOCK_FLAGS) -cp "$$cp:$$root/$(FLATLAF_JAR)" portus.Screenshots "$$root/docs/images"

# The workbench runs with every module on its classpath: it starts its own server in-process.
run-workbench: all
	$(JAVA) $(DOCK_FLAGS) -cp $(ALL_MODULES_CP):$(FLATLAF_JAR) portus.workbench.WorkbenchApp $(ARGS)

# The workbench app (.dmg on macOS, a folder on Linux) and the command-line tools, each with its own
# Java runtime, checked before packaging (tools/package/package.sh). Builds before the release are
# labelled "preview" in their file names; the release is make package LABEL=.
package: all
	@$(if $(JAVA_HOME),JAVA_HOME="$(JAVA_HOME)") VERSION="$(VERSION)" LABEL="$(LABEL)" bash tools/package/package.sh

# A release: make package twice with one fixed time, compared; then SHA256SUMS and an SBOM (syft,
# in Docker). SBOM=no skips the SBOM.
release: all
	@$(if $(JAVA_HOME),JAVA_HOME="$(JAVA_HOME)") VERSION="$(VERSION)" LABEL="$(LABEL)" SBOM="$(SBOM)" \
		bash tools/release/release.sh

clean:
	rm -rf $(BUILD_DIR)