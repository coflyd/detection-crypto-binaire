# Detection of cryptographic primitives in binaries -- single entry point.
#
#   make image    build the pinned Docker image (once, ~15 min the first time)
#   make corpus   compile the corpus (30 programs x 12 variants) + ground truth
#   make detect   run our detector and YARA over the whole corpus
#   make eval     metrics, figures, dataset statistics -> results/
#   make timing   repeated time measurements (long)
#   make test     unit tests (e.g. make test ARGS="-k aes" for one step only)
#   make report   compile report/rapport.pdf (needs latexmk on the host)
#   make all      image + corpus + detect + eval + test
#
# Everything runs INSIDE the container: nothing is needed on the host except Docker.
# If we are already inside the container (file /.dockerenv), commands run directly.

IMAGE  := cryptodetect:1.1
JOBS   ?= 8
ifeq ($(wildcard /.dockerenv),)
RUN := docker run --rm --platform linux/amd64 -v "$(CURDIR)":/work -w /work $(IMAGE)
else
RUN :=
endif

.PHONY: all image corpus corpus-quick detect eval timing test env clean shell report

all: image corpus detect eval test

image:
	docker build --platform linux/amd64 -t $(IMAGE) docker/

corpus:
	$(RUN) python3 corpus/build.py -j $(JOBS)

corpus-quick:
	$(RUN) python3 corpus/build.py --quick -j $(JOBS)

detect:
	$(RUN) python3 -m cryptodetect batch build/corpus/bin build/detections -j $(JOBS)
	$(RUN) python3 evaluation/yara_baseline.py build/corpus/bin build/yara

eval: env
	$(RUN) python3 evaluation/dataset_stats.py
	$(RUN) python3 evaluation/evaluate.py

timing:
	$(RUN) python3 evaluation/timing.py
	$(RUN) python3 evaluation/timing_table.py

test:
	$(RUN) python3 -m pytest -q tests $(ARGS)

env:
	@mkdir -p results
	$(RUN) bash evaluation/environment.sh > results/environment.txt

report:
	cd report && latexmk -pdf -interaction=nonstopmode rapport.tex

shell:
	docker run --rm -it --platform linux/amd64 -v "$(CURDIR)":/work -w /work $(IMAGE) bash

clean:
	rm -rf build
