# Leçon 7 — Évaluer un détecteur honnêtement

**Objectif** : calculer et *interpréter* précision et rappel, avec des intervalles de confiance,
et comparer à un outil existant sans le caricaturer.
**Code** : `evaluation/evaluate.py`, `evaluation/yara_baseline.py`, `evaluation/timing.py`.

---

## 1. L'unité de mesure : (binaire, famille)

Pour chaque binaire et chacune des 11 familles crypto : vérité ∈ {oui, non}, prédiction ∈ {oui, non}.

|  | vérité = oui | vérité = non |
|---|---|---|
| **annoncé** | TP (vrai positif) | FP (faux positif) |
| **pas annoncé** | FN (faux négatif) | TN (vrai négatif) |

* **Précision** = TP / (TP + FP) : « quand je dis AES, ai-je raison ? »
* **Rappel** = TP / (TP + FN) : « quand il y a de l'AES, est-ce que je le vois ? »
* **F1** = moyenne harmonique des deux.

Le CRC n'est pas compté : l'annoncer comme crypto serait une erreur, mais l'identifier comme CRC
est le comportement voulu.

## 2. Deux vérités, deux tableaux

* Vérité **présence** : mesure la détection de constantes *pour ce qu'elle prétend faire*.
* Vérité **usage** : mesure ce qu'un analyste veut vraiment savoir. Là, la liaison statique crée
  des faux positifs massifs (code lié mais non appelé), et la liaison dynamique des faux négatifs
  (crypto dans une `.so`).

## 3. Répétitions et intervalles de confiance

La détection est déterministe : la relancer donne le même chiffre. L'incertitude vient du
**corpus** (« si j'avais compilé d'autres programmes, aurais-je le même rappel ? »).
**Bootstrap par grappes** : les 12 variantes d'un même programme ne sont pas indépendantes
(même code source). On tire donc 1000 fois **30 programmes** *avec remise* (chaque programme
tiré apporte ses 12 variantes), on recalcule, on garde les percentiles 2,5 % et 97,5 %.
Graine fixée (42) → reproductible. Un bootstrap naïf sur les 360 binaires donnerait des
intervalles artificiellement étroits : c'est un point de méthode à expliquer dans le rapport.

Les **temps** (`make timing`), eux, varient : 5 répétitions par binaire, moyenne ± écart-type.

## 4. Comparer à YARA sans tricher

* Mêmes binaires strippés, mêmes familles, même vérité.
* findcrypt n'a **aucune** règle pour les courbes : comparer sur « toutes les familles » le
  désavantage par construction. On donne donc aussi la comparaison restreinte aux familles qu'il
  couvre (AES, SHA-1, SHA-256, SHA-512, MD5, ChaCha, RSA).
* Ses règles « hors familles » (`Big_Numbers*`, `BASE64_table`…) sont comptées à part : c'est
  le bruit que l'analyste doit trier.

## 5. Lire `results/summary.md`

1. Tableau principal : 5 systèmes × 2 vérités × 2 périmètres de familles.
2. Par famille : où chaque outil échoue.
3. Rappel par axe : effet de l'optimisation, du compilateur, de la liaison, de la bibliothèque.
4. Sensibilité de la marge : le compromis « table morte » contre « structure pointée par son début ».
5. `results/errors.md` : chaque erreur classée par cause, avec un exemple.

## 6. Ce qu'on attend dans le rapport

Pas seulement « précision = 0,97 », mais : *pourquoi* pas 1, *quelles* erreurs, sont-elles
corrigibles, et que disent-elles de la méthode ? Un résultat négatif (« AES-NI : rappel 0 sur
N binaires ») est un résultat, s'il est quantifié (énoncé §1.5).
