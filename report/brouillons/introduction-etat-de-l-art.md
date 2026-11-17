# Détection de primitives cryptographiques dans du binaire
## Introduction et état de l'art (brouillon v1, 6 octobre 2026)

> Brouillon destiné à être repris dans le rapport (sections 1 et 2). Les références sont numérotées [n] et listées à la fin. Les détails bibliographiques (pages, années) sont à vérifier sur les PDF avant le rendu. La référence [23] de l'énoncé n'étant pas connue à ce stade, la section 2.3 présente les approches alternatives principales de la littérature ; il faudra y raccrocher [23] dès qu'on l'aura identifiée.

---

## 1. Introduction

### 1.1 Contexte : pourquoi chercher la crypto dans un binaire

Un analyste qui reçoit un exécutable sans ses sources se pose presque toujours la même question : quelle cryptographie contient-il ? En **analyse de malware**, la réponse oriente tout le travail : un rançongiciel qui chiffre en AES-256 avec une clé enveloppée en RSA-2048 ne se traite pas comme un échantillon qui « chiffre » par XOR avec une clé fixe. En **audit** (logiciel embarqué, produit propriétaire, conformité), il s'agit de vérifier qu'aucun algorithme obsolète n'est utilisé, que la bibliothèque annoncée est bien celle qui est liée, ou qu'un composant n'implémente pas sa propre crypto « maison ».

Lire le désassemblage fonction par fonction ne passe pas à l'échelle : un binaire lié statiquement à OpenSSL contient des dizaines de milliers de fonctions, souvent sans symboles. Il faut donc des méthodes automatiques pour **localiser** et **identifier** les primitives.

### 1.2 L'idée de départ : les primitives ont des invariants

La plupart des primitives normalisées embarquent des **constantes fixes, longues et publiques**, qui se retrouvent telles quelles dans toute implémentation conforme :

| Primitive | Invariant | Pourquoi cette valeur | Source |
|---|---|---|---|
| AES | S-box de 256 octets (`63 7c 77 7b …`), S-box inverse (`52 09 6a d5 …`), T-tables (S-box combinée à MixColumns) | Inverse dans GF(2⁸) modulo x⁸+x⁴+x³+x+1, suivi d'une transformation affine ; choisie pour sa non-linéarité | FIPS 197 [1] |
| SHA-256 / SHA-224 | 8 mots H₀ (`0x6a09e667 …`), 64 mots K (`0x428a2f98 …`) | Parties fractionnaires des racines carrées / cubiques des premiers nombres premiers | FIPS 180-4 [2] |
| SHA-512 / SHA-384 | Mêmes constructions sur 64 bits, 80 mots K | Idem, sur 64 bits ; SHA-384 part des nombres premiers 9 à 16 | FIPS 180-4 [2] |
| ChaCha20 (et Salsa20) | `"expand 32-byte k"` = `0x61707865 0x3320646e 0x79622d32 0x6b206574` | Constante arbitraire mais publique qui remplit la matrice d'état ; partagée avec Salsa20 | RFC 8439 [3], Bernstein [4, 5] |
| RSA | Exposant public e = 65537 (= 2¹⁶+1), plus rarement 3 ou 17 ; OID `rsaEncryption` en DER | 65537 n'a que deux bits à 1 (exponentiation rapide) tout en évitant les attaques sur e petit | RFC 8017 [6] |
| Courbes elliptiques | p, a, b, G, n de P-256/P-384, secp256k1 ; p = 2²⁵⁵−19 et 121665 de Curve25519 ; d d'Ed25519 | Paramètres de domaine normalisés | FIPS 186-5 [7], SP 800-186 [8], SEC 2 [9], RFC 7748 [10], RFC 8032 [11] |
| CRC (non crypto) | Polynôme 0x04C11DB7 (réfléchi 0xEDB88320), CRC-32C 0x82F63B78, table de 256 mots | Code détecteur d'erreurs, **linéaire, sans clé** : ce n'est pas de la cryptographie | IEEE 802.3, RFC 3720 [12] |

Beaucoup de ces constantes sont des nombres « *nothing up my sleeve* » : on les dérive d'objets mathématiques simples (racines de nombres premiers) précisément pour montrer que le concepteur n'y a pas caché de porte dérobée. Cette propriété, voulue pour la confiance, fait d'elles d'excellentes **signatures**.

La force d'une signature dépend de son **entropie** : une S-box de 256 octets a une probabilité négligeable d'apparaître par hasard, alors que `0x00010001` (65537) apparaît dans n'importe quel binaire pour d'autres raisons. C'est pourquoi les signatures RSA et certaines constantes courtes doivent être **contextuelles** (associées à un module, une structure DER, un OID) ou signalées avec une faible confiance.

### 1.3 Pourquoi ce n'est pas suffisant

Trouver une constante répond à « *les octets sont-ils là ?* », pas à « *la primitive est-elle utilisée ?* ». Quatre écarts structurent le sujet :

1. **Une table n'est pas un appel.** Une liaison statique peut tirer du code mort ; une table peut être présente sans être jamais référencée par une instruction. → **faux positifs**.
2. **Une constante n'est pas toujours de la crypto.** Les tables de CRC, de compression (zlib) ou de hachage non cryptographique ressemblent à des tables crypto. → **faux positifs**.
3. **La primitive peut n'avoir aucune constante visible.** Implémentations **bitslicées** (AES calculé par des opérations booléennes, sans S-box en mémoire) [13, 14], **instructions matérielles** AES-NI et SHA-NI où la S-box est dans le processeur [15, 16], **tables générées à l'exécution** (S-box calculée au démarrage). → **faux négatifs**.
4. **L'adversaire peut cacher la constante.** Tables XORées, constantes encodées, obfuscation de flot (O-LLVM [17], Tigress), voire crypto en boîte blanche [18]. → **faux négatifs**, dont la gravité dépend du **modèle d'attaquant** : un développeur honnête qui compile normalement n'est pas un auteur de malware qui connaît les règles YARA et cherche à les contourner.

### 1.4 Problématique et périmètre (proposition)

> **Problématique.** Quelle précision et quel rappel une détection statique par invariants atteint-elle sur des binaires dont la cryptographie est connue par construction, comment ces performances varient-elles avec l'optimisation, la liaison et la bibliothèque, et quels cas lui échappent structurellement ?

Le travail comporte trois volets : (i) un **corpus** de binaires compilés par nous, donc à **vérité terrain** connue ; (ii) un **détecteur** dont chaque signature est expliquée à partir de la norme ; (iii) une **évaluation** comparée à un outil existant à base de règles YARA [19], suivie d'une analyse des erreurs et des limites.

**Hors périmètre** (à confirmer en phase 0) : architectures autres que x86-64, format PE si non traité, binaires packés, primitives post-quantiques, identification de protocoles complets (TLS, SSH) au-delà des primitives.

---

## 2. État de l'art

On classe les approches selon ce qu'elles observent : des **octets** (constantes), la **structure du code** (instructions, flot de données), ou l'**exécution** (traces, relations entrée/sortie).

### 2.1 Détection statique par constantes (l'approche du projet)

C'est l'approche historique et la plus répandue en pratique. Les outils de référence sont des **bases de motifs** appliquées au fichier :

- **FindCrypt / FindCrypt2** (greffon IDA, Guilfanov, 2006) et **signsrch** (Auriemma) : listes de constantes connues, recherchées dans l'image du binaire.
- **YARA** [19] et le fichier `crypto_signatures.yar` du projet Yara-Rules [20] : règles textuelles sur des motifs d'octets, devenues le standard de fait en analyse de malware. C'est l'outil de comparaison suggéré par l'énoncé.
- **capa** (Mandiant) [21] : règles combinant constantes, API importées et motifs d'instructions, attachées à des fonctions.

**Forces** : rapide, sans exécution, facile à expliquer, très bon rappel sur les implémentations « classiques » à tables. **Faiblesses** : tout ce qui est listé en 1.3. Ces outils sont en général évalués sur des cas d'usage, rarement sur un corpus à vérité terrain avec précision et rappel mesurés : c'est le manque que comble notre volet évaluation.

### 2.2 Approches structurelles statiques

- **Heuristiques d'instructions.** Le code crypto est riche en opérations arithmétiques et logiques (XOR, rotations, décalages) et pauvre en branchements. Caballero et al. [22] exploitent la proportion de ces instructions dans une fonction pour repérer des routines de chiffrement dans des botnets. Simple, mais confond la crypto avec la compression ou le traitement de signal. La recherche d'opcodes **AES-NI / SHA-NI** (`aesenc`, `sha256rnds2`) relève de cette famille et répond directement à un de nos cas de faux négatifs.
- **Isomorphisme de graphes de flot de données.** Lestringant, Guihéry et Fouque [24] construisent le graphe de flot de données (DFG) des fonctions et y recherchent des sous-graphes caractéristiques d'une primitive (par exemple la structure d'un tour d'AES ou d'un quart de tour de ChaCha). L'approche ne dépend pas des constantes : elle reconnaît une implémentation **bitslicée** ou à tables **générées**, tant que le calcul garde sa forme. Meijer, Moonsamy et Wetzels [25] (« *Where's Crypto?* ») étendent l'idée à l'identification de primitives **propriétaires** dans des micrologiciels.
- **Apprentissage automatique.** Des travaux plus récents (par exemple CryptoKnight, Hill et Bellekens [26]) classent les fonctions par réseau de neurones entraîné sur des binaires compilés. Résultats prometteurs mais dépendants du corpus d'entraînement, et difficiles à expliquer, ce qui va contre l'exigence « une signature que vous ne savez pas expliquer ne compte pas ».

### 2.3 Approches dynamiques et symboliques (alternatives pour les faux négatifs)

- **Heuristiques sur traces.** Gröbert, Willems et Holz [27] exécutent le programme, extraient les boucles et les blocs à forte densité arithmétique, puis **vérifient** l'hypothèse en recalculant la primitive de référence sur les entrées et sorties observées. La vérification par recalcul élimine presque tous les faux positifs.
- **Relation entrée/sortie sur boucles (Aligot).** Calvet, Fernandez et Marion [28] identifient des **boucles** dans une trace, reconstruisent leurs flux de paramètres, puis testent si la relation entrée/sortie coïncide avec celle d'une implémentation de référence (AES, RC4, TEA, MD5, RSA…). Comme seule la **fonction calculée** compte, l'approche résiste à l'obfuscation de code et aux implémentations sans tables, ce que la recherche de constantes ne peut pas faire.
- **Exécution symbolique (CryptoHunt).** Xu, Ming et Wu [29] associent les boucles du binaire à des boucles de référence par **équivalence de formules symboliques au bit près**, ce qui tient face à des obfuscations plus agressives qu'Aligot.

**Coût commun** : il faut **exécuter** le binaire (environnement, entrées qui déclenchent le chemin crypto, instrumentation type Pin), la couverture est limitée aux chemins parcourus, et l'analyse est beaucoup plus lente. Ces méthodes ne trouvent pas une primitive présente mais non exécutée, ce qui est d'ailleurs souvent la bonne réponse (code mort).

### 2.4 Synthèse : ce que chaque approche apporte sur nos faux négatifs

| Cas qui échappe aux constantes | Opcodes matériels | DFG [24, 25] | Trace + E/S [27, 28] | Symbolique [29] |
|---|---|---|---|---|
| AES-NI / SHA-NI | **oui** | non (pas de DFG logiciel) | oui (si exécuté) | partiel |
| AES bitslicé | non | **oui** | **oui** | oui |
| Tables générées à l'exécution | non | oui | **oui** | oui |
| Constantes encodées / XORées | non | oui | **oui** | oui |
| Obfuscation de flot (O-LLVM) | non | partiel | oui | **oui** |
| Coût | négligeable | statique, modéré | exécution, élevé | très élevé |

Lecture : la détection par constantes est un **premier filtre** peu coûteux et précis sur le code honnête ; la recherche d'opcodes comble à bas coût le cas AES-NI/SHA-NI ; les méthodes fondées sur la **sémantique** (DFG ou relation entrée/sortie) sont la réponse de la littérature aux implémentations sans tables et à l'adversaire actif. Pour notre section « Limites », on retiendra au moins Aligot [28] (ou [23] une fois identifiée) et on dira, catégorie par catégorie, combien de nos faux négatifs elle aurait récupérés en théorie.

---

## Références

Sources primaires uniquement (normes, RFC, articles, code de référence).

1. NIST, *FIPS 197 : Advanced Encryption Standard (AES)*, 2001, mise à jour 2023.
2. NIST, *FIPS 180-4 : Secure Hash Standard (SHS)*, 2015.
3. Y. Nir, A. Langley, *RFC 8439 : ChaCha20 and Poly1305 for IETF Protocols*, 2018.
4. D. J. Bernstein, « The Salsa20 family of stream ciphers », in *New Stream Cipher Designs*, LNCS 4986, 2008.
5. D. J. Bernstein, « ChaCha, a variant of Salsa20 », SASC 2008.
6. K. Moriarty et al., *RFC 8017 : PKCS #1 : RSA Cryptography Specifications Version 2.2*, 2016.
7. NIST, *FIPS 186-5 : Digital Signature Standard (DSS)*, 2023.
8. NIST, *SP 800-186 : Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*, 2023.
9. Certicom Research, *SEC 2 : Recommended Elliptic Curve Domain Parameters*, v2.0, 2010.
10. A. Langley, M. Hamburg, S. Turner, *RFC 7748 : Elliptic Curves for Security*, 2016.
11. S. Josefsson, I. Liusvaara, *RFC 8032 : Edwards-Curve Digital Signature Algorithm (EdDSA)*, 2017.
12. J. Satran et al., *RFC 3720 : iSCSI* (annexe sur CRC-32C), 2004 ; IEEE, *Std 802.3* (CRC-32).
13. E. Biham, « A fast new DES implementation in software », FSE 1997.
14. E. Käsper, P. Schwabe, « Faster and timing-attack resistant AES-GCM », CHES 2009. Code de référence : BearSSL, `aes_ct` (T. Pornin).
15. S. Gueron, *Intel Advanced Encryption Standard (AES) New Instructions Set*, livre blanc Intel, 2010.
16. S. Gulley et al., *Intel SHA Extensions*, livre blanc Intel, 2013.
17. P. Junod, J. Rinaldini, J. Wehrli, J. Michielin, « Obfuscator-LLVM: software protection for the masses », SPRO 2015.
18. S. Chow, P. Eisen, H. Johnson, P. van Oorschot, « White-box cryptography and an AES implementation », SAC 2002.
19. V. M. Alvarez, *YARA*, code source, https://github.com/VirusTotal/yara.
20. Projet Yara-Rules, `crypto/crypto_signatures.yar`, https://github.com/Yara-Rules/rules (commit exact à noter).
21. Mandiant, *capa*, code source, https://github.com/mandiant/capa.
22. J. Caballero, P. Poosankam, C. Kreibich, D. Song, « Dispatcher: enabling active botnet infiltration using automatic protocol reverse-engineering », ACM CCS 2009.
23. Référence [23] de l'énoncé : à identifier.
24. P. Lestringant, F. Guihéry, P.-A. Fouque, « Automated identification of cryptographic primitives in binary code with data flow graph isomorphism », ASIA CCS 2015.
25. C. Meijer, V. Moonsamy, J. Wetzels, « Where's Crypto?: Automated identification and classification of proprietary cryptographic primitives in binary code », USENIX Security 2021.
26. G. Hill, X. Bellekens, « CryptoKnight: generating and modelling compiled cryptographic primitives », *Information*, 2018.
27. F. Gröbert, C. Willems, T. Holz, « Automated identification of cryptographic primitives in binary programs », RAID 2011.
28. J. Calvet, J. M. Fernandez, J.-Y. Marion, « Aligot: cryptographic function identification in obfuscated binary programs », ACM CCS 2012.
29. D. Xu, J. Ming, D. Wu, « Cryptographic function detection in obfuscated binaries via bit-precise symbolic loop mapping », IEEE S&P 2017.

> Numérotation provisoire : dans le rapport, [22] et [23] doivent correspondre à celles de l'énoncé ; renuméroter au moment de l'intégration en LaTeX (BibTeX).
