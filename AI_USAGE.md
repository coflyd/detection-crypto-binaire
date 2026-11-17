# Déclaration d'usage d'assistants de génération de code

> Énoncé §1.6 : *« Leur usage est autorisé. Indiquez quel outil vous avez utilisé et sur quelles
> parties. Le code cryptographique ainsi produit doit être audité ligne à ligne, et cet audit doit
> figurer dans le rapport. […] Un usage non déclaré sera traité comme une fraude. »*
>
> Ce fichier est tenu **au fil de l'eau**. Chaque nouvelle utilisation y est ajoutée avec sa date.

## Outil

* **Claude (Anthropic), modèle Claude Opus 5.5, via Claude Code** (application de bureau).

## Journal

### 17–18 novembre 2026 — version de référence complète (branche `main`)

Généré par Claude, à partir de l'énoncé (sujet n°9) et des brouillons `report/brouillons/` :

| Partie | Fichiers | Contient de la crypto à auditer ? |
|---|---|---|
| Environnement | `docker/Dockerfile`, `Makefile`, `evaluation/environment.sh` | non (mais versions et empreintes à vérifier) |
| Programmes du corpus | `corpus/src/*.c`, `corpus/src/*.h` | **oui** : AES-128 (`aes128_core.h`), SHA-256, ChaCha20, AES-NI, appels OpenSSL/libsodium/mbedTLS/BearSSL |
| Vérité terrain | `corpus/manifest.json`, `corpus/groundtruth.py`, `corpus/build.py` | oui (affirmations sur l'usage indirect : DRBG, nonce ECDSA…) |
| Signatures | `cryptodetect/signatures/*.py` | **oui** : dérivation de toutes les constantes |
| Moteur | `cryptodetect/*.py` | non (algorithmique, ELF, désassemblage) |
| Évaluation | `evaluation/*.py` | non (statistiques) |
| Tests | `tests/*.py` | oui (valeurs de référence des normes) |
| Documentation | `README.md`, `docs/**`, ce fichier | — |

Ce qui n'a **pas** été généré : l'énoncé, les articles du dossier `Cryptography/`, les brouillons
`report/brouillons/*.md` (rédigés en octobre, voir leur propre en-tête).

### À partir du 18 novembre — travail en séance (branche `atelier`)

Les fonctions marquées `NotImplementedError("Étape …")` sont réécrites par l'étudiante, avec
l'aide de Claude en mode « professeur » (explications, revue, indices). Noter ici, pour chaque
séance : date, fichiers, ce qui a été écrit seule / suggéré / corrigé par l'assistant.

| Date | Fichier(s) | Écrit par moi | Aide de l'assistant |
|---|---|---|---|
| | | | |

## Ce que l'audit doit couvrir (à reporter dans `report/AUDIT.md` puis dans le rapport)

Pour chaque fichier « oui » ci-dessus :
1. **Ce que fait chaque bloc**, en mots simples, avec la référence de la norme (section, équation).
2. **Vérification indépendante** : un vecteur de test officiel, un recalcul à la main, un test unitaire.
3. **Défauts trouvés** et correction apportée (ou justification du statu quo).
4. **Propriétés de sécurité** : par ex. `aes128_core.h` n'est PAS à temps constant (accès mémoire
   dépendant de la clé → attaque par cache, Bernstein 2005) ; acceptable ici car il ne sert qu'à
   produire un binaire de test, jamais à protéger un secret. Le dire explicitement.

Défauts déjà identifiés pendant la génération (bon point de départ pour l'audit) :
* expression régulière `# 0x…` de `code.py` qui ne lisait que le `0` (corrigé, voir l'historique git) ;
* marge du filtre de références : 256 octets rattrapait la table morte (réglée par l'expérience) ;
* IV de SHA-256/512 en confiance haute → faux positifs BLAKE2 (passés en confiance basse) ;
* vérité terrain : `sodium_runtime_has_aesni` et `brainpoolP256r1` comptés à tort (exclus).
