# Leçon 8 — Ce que les constantes ne voient pas, et ce que propose la littérature

**Objectif** : écrire la section « Limites » exigée par l'énoncé §9.4 : ce que la détection par
constantes ne peut pas voir, **sous quel modèle d'attaquant**, et au moins une approche
alternative de la littérature (réf. [23]) avec ce qu'elle apporterait sur *nos* faux négatifs.
**Lectures** : Lestringant, Guihéry, Fouque, *Automated Identification of Cryptographic
Primitives in Binary Code with Data Flow Graph Isomorphism*, ASIA CCS 2015 (réf. [23]) ;
Calvet, Fernandez, Marion, *Aligot*, ACM CCS 2012 (PDF dans le dossier Cryptography) ;
Xu, Ming, Wu, *CryptoHunt*, IEEE S&P 2017 (PDF également fourni).

---

## 1. Toujours énoncer le modèle d'attaquant

L'énoncé (§1.4) : *« une affirmation de sécurité formulée sans modèle d'attaquant explicite ne
rapporte aucun point »*. Ici, deux adversaires très différents :

| Modèle | Qui | Ce qu'il fait | Ce qu'on peut affirmer |
|---|---|---|---|
| **A0 — non hostile** | développeur qui compile normalement | rien pour se cacher | nos chiffres de rappel s'appliquent |
| **A1 — évasion active** | auteur de malware qui connaît findcrypt/YARA | masque, génère ou remplace les tables | la détection par constantes n'offre **aucune** garantie : `trap_xor_sbox` suffit |

Phrase type pour le rapport : *« Contre A0, le rappel mesuré est X [IC]. Contre A1, un seul XOR
fait tomber le rappel à 0 (trap_xor_sbox, 12/12 variantes manquées) : la méthode n'est pas un
outil de sécurité face à un adversaire qui la connaît. »*

## 2. Les cas aveugles, quantifiés sur notre corpus

| Cas | Programme(s) | Pourquoi invisible | Ce qui le verrait |
|---|---|---|---|
| Instructions matérielles | `trap_aesni`, `sodium_aes256gcm` | S-box dans le CPU | opcodes (déjà ajouté) |
| Bitslicing | `bear_aes_ct_cbc` | S-box = circuit booléen | graphe de flot de données, E/S |
| Tables générées | `trap_runtime_sbox`, mbedTLS | table en `.bss` | E/S dynamique, DFG du générateur |
| Masquage | `trap_xor_sbox` | octets différents | E/S dynamique |
| Code mort | `trap_dead_table`, OpenSSL statique | présent mais jamais appelé | graphe d'appels, trace |

Les nombres exacts (combien de variantes ratées sur combien) sont dans `results/errors.md`.

## 3. L'approche de [23] : isomorphisme de graphes de flot de données

Idée : au lieu des *octets*, regarder le *calcul*. Pour une fonction, on construit son graphe de
flot de données (DFG : nœuds = opérations, arêtes = « le résultat de ceci entre dans cela »),
après normalisation (on oublie les registres, l'ordre des instructions…). Une primitive a des
sous-graphes caractéristiques (le quart de tour ChaCha : add, xor, rotation 16, add, xor,
rotation 12…). On cherche ces motifs par **isomorphisme de sous-graphe** (méthode de type VF2).

Ce que ça apporterait sur nos faux négatifs :
* **bitslicé** : oui en principe, le circuit de la S-box a une forme fixe ;
* **table générée** : oui, la boucle de génération (inverse + affine) est un motif ;
* **masquée** : non directement (l'accès à la table masquée ressemble à un accès normal), mais le
  reste du tour AES (MixColumns, xtime) est reconnaissable ;
* **AES-NI** : non (pas de calcul logiciel) — les opcodes suffisent de toute façon.

Coûts : il faut écrire des motifs par primitive, l'isomorphisme de sous-graphe est NP-complet
(coûteux sur de grosses fonctions), et l'obfuscation de flot (O-LLVM) déforme le graphe.

## 4. Les approches dynamiques : Aligot, CryptoHunt

* **Aligot** (Calvet et al. 2012) : on **exécute**, on repère les boucles dans la trace, on extrait
  leurs entrées/sorties, puis on teste si `sortie = AES_ref(entrée, clé)` pour une implémentation
  de référence. Seule compte la *fonction calculée* : insensible au masquage, au bitslicing, à
  l'obfuscation de code. Mais il faut exécuter le bon chemin, instrumenter (Pin), et c'est lent.
* **CryptoHunt** (Xu et al. 2017) : exécution symbolique au bit près sur les boucles, puis
  équivalence de formules avec une référence. Encore plus robuste à l'obfuscation, encore plus cher.

## 5. Synthèse à mettre dans le rapport

| | Constantes (nous) | + opcodes | DFG [23] | Aligot / CryptoHunt |
|---|---|---|---|---|
| Coût | ms, statique | ms | statique, modéré | exécution, élevé |
| AES-NI | ✗ | ✓ | ✗ | ✓ (si exécuté) |
| Bitslicé | ✗ | ✗ | ✓ | ✓ |
| Table générée | ✗ | ✗ | ✓ | ✓ |
| Masquage (A1) | ✗ | ✗ | partiel | ✓ |
| Code mort | FP | FP | FP | ✓ (non exécuté → non signalé) |

Conclusion type : la recherche de constantes est un **premier filtre** très rapide et très précis
contre A0 ; les opcodes comblent à coût nul le cas matériel ; les méthodes sémantiques (DFG,
E/S) sont la réponse de la littérature aux implémentations sans table et à l'adversaire A1.
