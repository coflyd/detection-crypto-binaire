# Leçon 1 — Qu'y a-t-il dans un exécutable ?

**Objectif** : savoir où une constante crypto peut se cacher dans un binaire Linux, et la
trouver à la main avant de l'automatiser.
**Durée** : 1 h 30. **Prérequis** : `make image` et `make corpus-quick` ont tourné.

Ouvre un terminal dans le conteneur : `make shell`. Toutes les commandes ci-dessous s'y tapent.

---

## 1. Du code C au binaire

```
ref_aes128.c ──gcc──▶ ref_aes128 (ELF)
                      ├── .text    : les instructions machine (le code compilé)
                      ├── .rodata  : les constantes (« read-only data ») ← la S-box va ici
                      ├── .data    : les variables globales initialisées
                      ├── .bss     : les variables globales à zéro (n'occupe pas de place dans le fichier)
                      └── .symtab  : les NOMS des fonctions et variables (supprimé par `strip`)
```

Dans `corpus/src/ref_aes128.c`, la ligne
`static const uint8_t SBOX[256] = AES_SBOX_INIT;` est `const` → le compilateur la range en `.rodata`.

### À faire
```bash
readelf -S -W build/corpus/unstripped/ref_aes128__gcc__O2__static | grep -E "text|rodata|data|bss"
```
Note l'adresse (`Addr`) et le décalage dans le fichier (`Off`) de `.rodata`.

## 2. Trouver la S-box à la main

La S-box AES commence par `63 7c 77 7b f2 6b 6f c5` (FIPS 197, figure 7).

```bash
xxd -p build/corpus/bin/ref_aes128__gcc__O2__static | tr -d '\n' | grep -ob 637c777bf26b6fc5
```
Le nombre affiché est une position en caractères hexadécimaux : divise par 2 pour avoir l'offset
en octets dans le fichier. Vérifie qu'il tombe dans l'intervalle de `.rodata` (`Off` … `Off+Size`).

**Question** : pourquoi ça marche aussi sur le binaire *strippé* (`bin/`) ?
<details><summary>Réponse</summary>`strip` enlève les noms (symboles), pas les données. La
table est nécessaire à l'exécution, donc elle reste. C'est tout l'intérêt de la détection par
constantes : elle ne dépend pas des symboles.</details>

## 3. Les constantes dans le code : les « immédiats »

Quand une constante est petite (32 ou 64 bits), le compilateur l'écrit souvent **dans
l'instruction elle-même** :

```bash
objdump -d -M intel --no-show-raw-insn build/corpus/bin/ref_chacha20__gcc__O2__dynamic | grep -i 61707865
```
Tu dois voir quelque chose comme `mov DWORD PTR [rsp+...],0x61707865` : c'est `"expa"`, le début
de `"expand 32-byte k"`. Dans le fichier, l'instruction est encodée `C7 44 24 xx 65 78 70 61` :
les 4 derniers octets sont la constante **en little-endian** (octet de poids faible d'abord).

> **À retenir — boutisme.** x86-64 est *little-endian* : le mot `0x61707865` est stocké
> `65 78 70 61`. Une table de mots de 32 bits n'a donc pas les mêmes octets selon qu'elle a été
> écrite par un compilateur x86 ou recopiée depuis une norme (souvent en big-endian). Le
> détecteur cherche les deux.

## 4. Statique ou dynamique ?

```bash
ls -la build/corpus/bin/ossl_sha256__gcc__O2__*
file build/corpus/bin/ossl_sha256__gcc__O2__*
```
* **dynamique** (~15 Kio) : le binaire ne contient que *l'appel* ; le code de SHA-256 est dans
  `libcrypto.so.3`, chargé au lancement. Le binaire ne contient **aucune** constante SHA-256.
* **statique** (~5 Mio) : tout `libcrypto` utile a été **copié** dedans… et beaucoup plus que
  nécessaire. Compte ce qu'on y trouve :

```bash
python3 -m cryptodetect scan build/corpus/bin/ossl_sha256__gcc__O2__static
```
Le programme ne fait qu'un SHA-256, et pourtant on trouve AES, ChaCha, MD5, P-256… C'est le
premier grand résultat du projet : **présence ≠ usage**.

**Question** : en dynamique, comment savoir quand même que le programme fait du SHA-256 ?
<details><summary>Réponse</summary>Il doit *nommer* la fonction qu'il importe :
<code>readelf --dyn-syms -W … | grep UND</code> montre <code>EVP_sha256</code>. C'est la
détection par imports (<code>cryptodetect/imports.py</code>) — un indice d'usage, pas de présence.</details>

## 5. Ce qu'il faut retenir

1. Une constante crypto vit en `.rodata` (table) ou en `.text` (immédiat).
2. Elle survit au `strip` ; les noms de fonctions, non.
3. Little-endian : il faut chercher les deux ordres d'octets.
4. Statique = trop de choses présentes ; dynamique = rien de présent. Il faut deux vérités
   terrain (présence, usage), voir leçon 5.

**Pour le rapport** : un paragraphe de méthode qui explique où vivent les constantes et
pourquoi le strip ne les retire pas (cite la spécification ELF : *System V ABI, AMD64 supplement*).
