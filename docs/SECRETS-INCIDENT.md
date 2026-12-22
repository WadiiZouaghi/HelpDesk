# Fuite de secrets : « révoquer d'abord, purger ensuite » (§4.4)

Secrets exposés volontairement dans la base v0 (faille F5) :

| Secret | Où | Depuis |
|--------|----|--------|
| `SECRET_KEY` Flask (signe les cookies de session) | `app/config.py`, en dur | commit initial `908b251` (réécrit) |
| Mot de passe PostgreSQL | `.env` committé + valeur par défaut dans `app/config.py` | idem |

Un secret poussé sur un dépôt distant doit être considéré **compromis** : il a pu être cloné,
indexé, copié dans des journaux de CI. Le purger de l'historique ne le « dé-publie » pas.
C'est pourquoi la **rotation précède toujours** le nettoyage de l'historique.

## Chronologie réelle

| Étape | Action | Preuve |
|-------|--------|--------|
| 1. Détection | `secrets:gitleaks` casse le pipeline : `SECRET_KEY` trouvée dans `app/config.py` (commit `908b251`) | pipeline rouge sur v0, `docs/evidence/04-gitleaks-avant-purge.txt` |
| 2. Révocation / rotation | Nouvelle `SECRET_KEY` et nouveau mot de passe DB aléatoires (`scripts/new-env.ps1`), injectés **à l'exécution** (`.env` non versionné, puis Secret Kubernetes). | `docs/evidence/01-rotation-secrets.txt` |
| 3. Vérification de la révocation | Un vrai cookie de session émis par v0 (ancienne clé) est **refusé** par v1 (302 → `/login`). Une connexion réseau à PostgreSQL avec l'ancien mot de passe échoue (`password authentication failed`). | idem |
| 4. Suppression du code | Commit `fix(F5)` : clé et mot de passe retirés du code, `.env` retiré de l'index, `.env.example` + `.gitignore`. | `git log --grep F5` |
| 5. Purge de l'historique | `git filter-repo --replace-text` (les deux valeurs → `***REMOVED-…***`) et `--path .env --invert-paths` (fichier retiré de tous les commits). Sauvegarde préalable en bundle git hors dépôt. | 6 occurrences avant, 0 après ; `.env` absent de tout commit |
| 6. Publication | `main` est protégée : force-push autorisé **temporairement**, `git push --force` de `main` et du tag `v0-vulnerable`, puis protection rétablie immédiatement. | réglages GitLab, branche à nouveau non force-pushable |
| 7. Nettoyage côté serveur | Upload du `commit-map` de filter-repo dans *Settings › Repository › Repository cleanup* : GitLab supprime les références internes (pipelines, MR) vers les anciens commits. | « Repository cleanup has started » |
| 8. Contrôle final | gitleaks sur **tout** l'historique : `no leaks found`. Le job `secrets:gitleaks` est vert. | `docs/evidence/05-gitleaks-apres-purge.txt` |

## Ce que la purge ne garantit pas (limites assumées)

- Tout clone, fork ou cache réalisé avant la purge contient encore les anciennes valeurs : seule
  la rotation (étape 2) neutralise réellement la fuite.
- Les anciens journaux de jobs CI restent consultables ; ici gitleaks y avait déjà **caviardé** la
  valeur (`--redact`), ce qui limite l'exposition.
- La réécriture d'historique change les SHA : toute personne ayant cloné le dépôt doit re-cloner.
- Les secrets ne sont pas chiffrés « au repos » dans etcd sur le cluster local (kind) : en
  production il faudrait activer le chiffrement etcd ou un coffre (Vault, External Secrets).

## Prévention

- `secrets:gitleaks` bloque toute nouvelle fuite (tolérance zéro, `SECURITY-POLICY.md`).
- `SECRET_KEY` / `DATABASE_URL` sont **obligatoires** : l'application refuse de démarrer sans elles,
  il n'existe plus de valeur par défaut qui pourrait finir en production.
- Recommandé (non mis en place ici) : hook `pre-commit` gitleaks local, pour bloquer avant le push.
