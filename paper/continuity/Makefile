.PHONY: all supplements check source clean

BUILD := build
PYTHON ?= python3
TEX_SOURCES := $(filter-out joc-submission.tex supporting-extensions-submission.tex supporting-evidence-submission.tex,$(wildcard *.tex)) \
  $(wildcard artifacts/concrete-bounds/*.tex) \
  $(wildcard artifacts/experiment-completion/*-table.tex)
SOURCES := $(TEX_SOURCES) references.bib sn-jnl.cls joc-basic.bst

all: continuity.pdf supplements

supplements: supporting-extensions.pdf supporting-evidence.pdf

joc-submission.tex: $(TEX_SOURCES) flatten_manuscript.py
	$(PYTHON) "$(CURDIR)/flatten_manuscript.py"

figures/confirmation-cut.pdf: figures/confirmation-cut.tex figures/confirmation-cut.tikz
	mkdir -p $(BUILD)/figures
	cd figures && latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=../$(BUILD)/figures confirmation-cut.tex
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log confirmation-cut.log < "$(BUILD)/figures/confirmation-cut.log"
	cp $(BUILD)/figures/confirmation-cut.pdf $@

continuity.pdf: joc-submission.tex $(SOURCES) figures/confirmation-cut.pdf
	latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=$(BUILD) joc-submission.tex
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log joc-submission.log < "$(BUILD)/joc-submission.log"
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log joc-submission.blg < "$(BUILD)/joc-submission.blg"
	cp $(BUILD)/joc-submission.pdf $@

supporting-extensions-submission.tex: $(TEX_SOURCES) flatten_manuscript.py joc-submission.tex
	$(PYTHON) "$(CURDIR)/flatten_manuscript.py" --entry supporting-extensions.tex --output $@ --manifest supporting-extensions-manifest.json --label-source main=joc-submission.tex

supporting-extensions.pdf: supporting-extensions-submission.tex continuity.pdf $(SOURCES)
	latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=$(BUILD) supporting-extensions-submission.tex
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log supporting-extensions.log < "$(BUILD)/supporting-extensions-submission.log"
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log supporting-extensions.blg < "$(BUILD)/supporting-extensions-submission.blg"
	cp $(BUILD)/supporting-extensions-submission.pdf $@

supporting-evidence-submission.tex: $(TEX_SOURCES) flatten_manuscript.py joc-submission.tex supporting-extensions-submission.tex
	$(PYTHON) "$(CURDIR)/flatten_manuscript.py" --entry supporting-evidence.tex --output $@ --manifest supporting-evidence-manifest.json --label-source main=joc-submission.tex --label-source extensions=supporting-extensions-submission.tex

supporting-evidence.pdf: supporting-evidence-submission.tex supporting-extensions.pdf $(SOURCES)
	latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=$(BUILD) supporting-evidence-submission.tex
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log supporting-evidence.log < "$(BUILD)/supporting-evidence-submission.log"
	$(PYTHON) "$(CURDIR)/check_build.py" --check-log supporting-evidence.blg < "$(BUILD)/supporting-evidence-submission.blg"
	cp $(BUILD)/supporting-evidence-submission.pdf $@

check: all
	mkdir -p "$(BUILD)"
	$(PYTHON) "$(CURDIR)/artifacts/android-16k-device/verify.py"
	$(PYTHON) "$(CURDIR)/test_build_diagnostics.py"
	$(PYTHON) "$(CURDIR)/artifacts/chain-prefix/check_prefix.py"
	$(PYTHON) "$(CURDIR)/artifacts/native-online-chain/check_native_chain.py"
	$(PYTHON) "$(CURDIR)/artifacts/guarded-provenance/check_indexed_exposure.py" --output "$(CURDIR)/$(BUILD)/indexed-exposure.json"
	$(PYTHON) "$(CURDIR)/artifacts/guarded-provenance/review_indexed_exposure.py" --output "$(CURDIR)/$(BUILD)/indexed-exposure-review.json"
	$(PYTHON) "$(CURDIR)/artifacts/bootstrap/entry/check_entry.py" --source-root "$(CURDIR)/artifacts/bootstrap/entry/source" --output "$(CURDIR)/$(BUILD)/bootstrap-entry.json"
	$(PYTHON) "$(CURDIR)/artifacts/bootstrap/terminal/check_connection.py" --source-root "$(CURDIR)/artifacts/bootstrap/terminal/source" --output "$(CURDIR)/$(BUILD)/bootstrap-terminal.json"
	$(PYTHON) "$(CURDIR)/artifacts/bootstrap/reply/check_source_adapter.py" --source-root "$(CURDIR)/artifacts/bootstrap/reply/source" --output "$(CURDIR)/$(BUILD)/bootstrap-reply.json"
	$(PYTHON) "$(CURDIR)/artifacts/bootstrap/initial/check_initial_source.py" --source-root "$(CURDIR)/artifacts/bootstrap/initial/source" --output "$(CURDIR)/$(BUILD)/bootstrap-initial.json"
	$(PYTHON) "$(CURDIR)/artifacts/matched-comparison/analyze_matched.py" --check
	$(PYTHON) "$(CURDIR)/artifacts/matched-comparison/budget_figure.py" --check "$(CURDIR)/evaluation.tex"
	$(PYTHON) "$(CURDIR)/artifacts/matched-comparison/check_input_controls.py"
	$(PYTHON) "$(CURDIR)/artifacts/matched-comparison/test_audit_input_boundaries.py"
	$(PYTHON) "$(CURDIR)/artifacts/retry-readiness/analyze_retry.py" --check
	$(PYTHON) "$(CURDIR)/artifacts/latency/analyze_latency.py" --check
	$(PYTHON) "$(CURDIR)/artifacts/concrete-bounds/check_bounds.py"
	$(PYTHON) "$(CURDIR)/artifacts/symbolic-query-completion/verify_completion.py"
	$(PYTHON) "$(CURDIR)/artifacts/experiment-completion/check_sweep_archive.py" > "$(CURDIR)/$(BUILD)/expanded-sweep-check.json"
	$(PYTHON) "$(CURDIR)/artifacts/experiment-completion/analyze_latency.py" --check > "$(CURDIR)/$(BUILD)/expanded-latency-check.json"
	$(PYTHON) "$(CURDIR)/artifacts/experiment-completion/render_tables.py" --check > "$(CURDIR)/$(BUILD)/expanded-table-check.json"
	$(PYTHON) "$(CURDIR)/artifacts/experiment-completion/verify_packet.py" > "$(CURDIR)/$(BUILD)/expanded-packet-check.json"
	$(PYTHON) "$(CURDIR)/check_build.py" $(if $(REVIEWED_PDF),--reference-stdin < "$(REVIEWED_PDF)")

source: check
	$(PYTHON) "$(CURDIR)/export_submission.py" --output "$(CURDIR)/$(BUILD)/joc-source.zip"

clean:
	latexmk -C -outdir=$(BUILD) joc-submission.tex
	latexmk -C -outdir=$(BUILD) supporting-extensions-submission.tex supporting-evidence-submission.tex
	cd figures && latexmk -C -outdir=../$(BUILD)/figures confirmation-cut.tex
