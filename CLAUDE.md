# CLAUDE.md — ble_tools

Outil de pentest BLE en ligne de commande (backend `bleak` par défaut, `bluepy` en option sous Linux) + interface web locale (`ble_web.py`). Code et doc en **anglais** ; l'interface web est bilingue FR/EN (i18n).

## Règle : toujours tenir la documentation à jour

Dès qu'on **ajoute ou modifie** une commande, une option, un flag ou un comportement visible par l'utilisateur, on met la doc à jour **dans le même changement** (même commit). Un changement de fonctionnalité sans mise à jour de doc est considéré comme incomplet.

Concrètement, à chaque évolution, vérifier et mettre à jour :
- le **texte d'aide `--help`** (argparse : `help=`, `description=`) de la/les commande(s) touchée(s) ;
- le **`README.md`** : table « Vue d'ensemble », section de la commande concernée, exemples, et toute section impactée (appairage, limites, dépannage…) ;
- les docs annexes si pertinent (`AUDIT-COVERAGE.md`, `TEST-LINUX.md`) ;
- les chaînes i18n de `ble_web.html` (clés `en` **et** `fr`) si l'UI web change.

Avant de conclure une tâche : relire ce qui a changé et confirmer que le README reflète le comportement réel (pas l'ancien). En anglais, sans accent dans le code.
