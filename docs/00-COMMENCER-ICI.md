# Commencer ici

> Tu ouvres ce dépôt pour la première fois ? Lis cette page en entier (15 minutes), puis ouvre
> [`ROADMAP.md`](ROADMAP.md). Ne lis pas le code tout de suite.

## 1. Le projet en une phrase

On reçoit un exécutable **sans ses sources** et on veut dire **quelle cryptographie il contient**,
en cherchant les **constantes** que chaque algorithme est obligé d'embarquer, puis on **mesure**
honnêtement à quel point ça marche (et quand ça ne marche pas).

## 2. Pourquoi ça marche (l'intuition)

Un algorithme normalisé, c'est une recette publique. Beaucoup de recettes contiennent des
« ingrédients » fixes, longs et toujours identiques :

| Algorithme | Ingrédient fixe | Ce que c'est |
|---|---|---|
| AES | une table de 256 octets (`63 7c 77 7b …`) | la « S-box », une permutation des octets |
| SHA-256 | 64 nombres de 32 bits (`0x428a2f98 …`) | des racines cubiques de nombres premiers |
| ChaCha20 | la chaîne `"expand 32-byte k"` | 16 octets écrits au début de l'état interne |
| P-256 | un nombre premier de 256 bits, un point de base… | les paramètres de la courbe |

Si on trouve ces octets dans un binaire, il y a de fortes chances que l'algorithme y soit.
C'est exactement comme chercher un mot rare dans un livre : s'il est assez long et assez
improbable, le trouver par hasard est quasi impossible.

## 3. Pourquoi ça ne suffit pas (le cœur intellectuel du sujet)

| Situation | Conséquence | Où on le voit dans notre corpus |
|---|---|---|
| La table est là mais personne ne l'utilise | **faux positif** | `trap_dead_table`, OpenSSL lié statiquement |
| Une table ressemble à de la crypto sans en être | **faux positif** | CRC-32 (zlib) ; IV de BLAKE2b = IV de SHA-512 |
| L'algorithme est là mais sans table | **faux négatif** | AES-NI, AES bitslicé (BearSSL), S-box calculée, mbedTLS |
| Quelqu'un cache la table exprès | **faux négatif** | `trap_xor_sbox` |

Le sujet ne demande pas un détecteur parfait : il demande de **mesurer** ses erreurs et de les
**expliquer**. « Nous n'avons rien trouvé » est une conclusion valable *si elle est quantifiée*.

## 4. Les trois briques du projet

```
   corpus/                       cryptodetect/                    evaluation/
 ┌───────────────┐   binaires   ┌──────────────────┐  JSON     ┌────────────────────┐
 │ 30 programmes │ ───────────▶ │ notre détecteur  │ ────────▶ │ précision / rappel │
 │ C, crypto     │   strippés   │ (constantes,     │           │ vs vérité terrain  │
 │ CONNUE        │              │  références,     │           │ et vs YARA         │
 │ x 12 variantes│ ── vérité ──▶│  opcodes...)     │           │ -> results/        │
 └───────────────┘   terrain    └──────────────────┘           └────────────────────┘
```

1. **Corpus** (`corpus/`) : on compile nous-mêmes des programmes dont on *connaît* la crypto
   (gcc/clang × -O0/-O2/-Os × statique/dynamique). C'est la « vérité terrain ».
2. **Détecteur** (`cryptodetect/`) : l'outil qui cherche les constantes.
3. **Évaluation** (`evaluation/`) : on compare ce que le détecteur annonce à la vérité, et à un
   outil existant (règles YARA findcrypt).

## 5. Comment lire ce dépôt

| Tu veux… | Va voir |
|---|---|
| le planning jour par jour jusqu'au rendu | [`ROADMAP.md`](ROADMAP.md) ; la 1re séance : [`SEANCE-1.md`](SEANCE-1.md) |
| apprendre la crypto nécessaire, pas à pas | [`cours/`](cours/) (8 leçons, dans l'ordre) |
| comprendre une signature précise | [`fiches-signatures.md`](fiches-signatures.md) |
| relancer toutes les mesures | [`../README.md`](../README.md) → `make all` |
| les chiffres | [`../results/summary.md`](../results/summary.md) |
| les règles du rendu (IA, audit) | [`../AI_USAGE.md`](../AI_USAGE.md) |
| le rapport | [`../report/`](../report/) |

## 6. Les deux branches git

* **`main`** : la solution complète, écrite par Claude pendant la nuit du 17 au 18 novembre.
  Elle sert de **référence** et de filet de sécurité : tout y tourne et les résultats existent.
* **`atelier`** : la même chose, mais les fonctions centrales sont vides
  (`raise NotImplementedError("Étape …")`). C'est là qu'on code ensemble, étape par étape ;
  les tests (`make test`) disent quand une étape est finie.

Pourquoi les deux ? Parce que l'énoncé (§1.6) note **l'audit** du code produit par une IA :
*« du code correct que vous ne savez pas expliquer ne rapporte pas de points »*. En réécrivant
les morceaux importants toi-même, tu sauras les expliquer ligne à ligne à l'oral et dans le rapport.

## 7. Petit glossaire

| Mot | Sens ici |
|---|---|
| **primitive** | brique crypto de base : un chiffrement (AES), un hachage (SHA-256), une signature (ECDSA)… |
| **ELF** | format des exécutables Linux |
| **section** | morceau d'un ELF : `.text` (code), `.rodata` (constantes), `.data`… |
| **strippé** | binaire dont on a retiré les noms de fonctions (symboles) : la situation réelle de l'analyste |
| **statique / dynamique** | la bibliothèque crypto est copiée DANS le binaire / chargée depuis un `.so` au lancement |
| **immédiat** | constante écrite directement dans une instruction (`mov eax, 0x6a09e667`) |
| **vérité terrain** | ce qu'on sait être vrai, indépendamment du détecteur |
| **KAT** | *Known Answer Test* : vecteur de test officiel (entrée → sortie attendue) |
| **précision** | parmi ce que j'annonce, quelle part est vraie ? |
| **rappel** | parmi ce qui est vrai, quelle part ai-je trouvée ? |
