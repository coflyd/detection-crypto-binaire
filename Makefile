# Détection de primitives cryptographiques dans du binaire -- point d'entrée unique.
#
#   make image    construit l'image Docker figée (une fois, ~10 min la 1re fois)
#   make corpus   compile le corpus (27 programmes x 12 variantes) + vérité terrain
#   make detect   lance notre détecteur et YARA sur tout le corpus
#   make eval     métriques, figures, statistiques du jeu -> results/
#   make timing   mesures de temps répétées (long)
#   make test     tests unitaires (ex. : make test ARGS="-k aes" pour une seule étape)
#   make all      image + corpus + detect + eval + test
#
# Tout s'exécute DANS le conteneur : aucune dépendance sur la machine hôte hormis Docker.
# Si l'on est déjà dans le conteneur (fichier /.dockerenv), on exécute directement.

IMAGE  := cryptodetect:1.0
JOBS   ?= 8
ifeq ($(wildcard /.dockerenv),)
RUN := docker run --rm --platform linux/amd64 -v "$(CURDIR)":/work -w /work $(IMAGE)
else
RUN :=
endif

.PHONY: all image corpus corpus-quick detect eval timing test env clean shell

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

test:
	$(RUN) python3 -m pytest -q tests $(ARGS)

env:
	@mkdir -p results
	$(RUN) bash evaluation/environment.sh > results/environment.txt

shell:
	docker run --rm -it --platform linux/amd64 -v "$(CURDIR)":/work -w /work $(IMAGE) bash

clean:
	rm -rf build
