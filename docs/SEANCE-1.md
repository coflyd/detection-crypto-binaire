# Séance 1 (mercredi 18 novembre) — déroulé détaillé

> Durée : 2 h. But : que tu aies **vu de tes yeux** une constante crypto dans un binaire, et que
> tu saches où tu vas pendant les trois semaines. On ne code presque pas aujourd'hui.

## 0. Avant la séance (10 min, seule)

- [ ] Lancer Docker Desktop.
- [ ] Dans un terminal :
  ```bash
  cd ~/Desktop/Cryptography/detection-crypto-binaire
  git checkout main     # la solution : le détecteur y fonctionne déjà
  make image          # si l'image n'existe pas déjà (≈ 10 min)
  ls build/corpus/bin | wc -l   # 360 : le corpus complet a été construit cette nuit, rien à refaire
  ```
- [ ] Lire [`00-COMMENCER-ICI.md`](00-COMMENCER-ICI.md).

## 1. Le sujet, reformulé (15 min, ensemble)

Questions auxquelles tu dois pouvoir répondre en une phrase à la fin :
1. Que veut dire « détecter une primitive » ? Présence des octets, ou usage par le programme ?
2. Pourquoi l'énoncé insiste-t-il sur la *vérité terrain* ?
3. Qu'est-ce qu'un faux positif ici ? Un faux négatif ? Donne un exemple de chaque.

## 2. Anatomie d'un binaire (30 min) — leçon 01

Dans `make shell` :
```bash
B=build/corpus/bin/ref_aes128__gcc__O2__static
readelf -S -W $B | grep -E " \.text| \.rodata"
xxd -p $B | tr -d '\n' | grep -ob 637c777bf26b6fc5
```
Exercice : convertir la position trouvée en offset (÷ 2), vérifier qu'elle est dans `.rodata`,
puis retrouver la même S-box dans `ref_aes128__gcc__O2__dynamic`. Pourquoi l'offset change-t-il ?

## 3. Les trois pièges, en direct (30 min)

```bash
python3 -m cryptodetect scan build/corpus/bin/trap_dead_table__gcc__O2__static
python3 -m cryptodetect scan build/corpus/bin/trap_aesni__gcc__O2__static
python3 -m cryptodetect scan build/corpus/bin/ossl_sha256__gcc__O2__static
```
Pour chacun : qu'affirme l'outil ? Est-ce vrai ? Est-ce *utile* à un analyste ?
(On note les réponses : elles deviendront la section « Analyse des erreurs » du rapport.)

## 4. Première brique de code (25 min) — début de la leçon 02

On passe sur la branche d'exercice (`git checkout atelier` ; le dossier `build/` est partagé
entre les branches, pas besoin de recompiler le corpus). Ouvrir `cryptodetect/signatures/aes.py` et coder **`gmul`** ensemble :
multiplication dans GF(2⁸). Vérification :
```bash
make test ARGS="-k gf256"
```
(`ginv` dépend de `gmul` : si on a le temps, on l'enchaîne.)

## 5. Ce qu'on note avant de partir (10 min)

- [ ] Ajouter une ligne au journal de [`../AI_USAGE.md`](../AI_USAGE.md) (date, ce que tu as écrit).
- [ ] Tes questions ouvertes, en vrac, dans un fichier `notes.md` (non versionné si tu préfères).
- [ ] Devoir pour J2 : lire la leçon 02 jusqu'au §3 inclus.
