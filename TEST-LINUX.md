# Checklist — test réel sous Linux (avec adaptateur Bluetooth)

Ce que WSL **ne peut pas** couvrir (pas de contrôleur BT) et qu'il faut valider
sur une vraie machine Linux avec un adaptateur Bluetooth 4.0+ allumé.

> Pour la vision d'ensemble (toutes les dimensions d'un audit BLE, l'existant
> vs le reste à développer) : [AUDIT-COVERAGE.md](AUDIT-COVERAGE.md).
> Cette checklist-ci valide **l'existant** ; au fur et à mesure que de
> nouvelles commandes arrivent (ex. `report`, `report --diff`), ajouter leur
> ligne de test ici.

Cible de référence : BLE CTF ESP32 — MAC `AC:EB:E6:DA:26:8A`, nom `BLECTF_268A`.

> ⚠️ **Pas de spoil du CTF.** Pour tout ce qui écrit/teste sur la cible, se
> limiter aux handles **non-challenge** : `0x29` (score) et `0x2b` (submit).
> `recon`, `info`, `listen` et `audit passif|actif|gatt` sont OK partout.
> Ne jamais lire/divulguer la valeur d'un handle de flag.

---

## 0. Environnement

- [ ] `./install.sh --dry-run` → vérifie et n'installe rien, résumé cohérent
- [ ] `./install.sh` → crée `.venv/`, installe bleak, confirmations `[y/N]` OK
- [ ] `python ble_tools.py doctor` → **tout `✓`**, code sortie `0`
      (sinon suivre les messages : `bluez`, `systemctl enable --now bluetooth`,
      `rfkill unblock bluetooth`, groupe `bluetooth`)
- [ ] `echo $?` après un `doctor` sur machine **sans** adaptateur → `1` (bloquant)

## 1. Backend bleak (défaut) — sans root

> **Scan passif & BlueZ experimental.** Sous Linux, le scan passif (défaut de
> `recon`) exige que BlueZ tourne en mode expérimental (API Advertisement
> Monitor) : `Experimental = true` dans `/etc/bluetooth/main.conf` puis
> `sudo systemctl restart bluetooth`. Sinon, `recon` affiche la marche à suivre
> et bascule sur `recon --active`. `doctor` indique l'état du mode expérimental.

- [x] `python ble_tools.py recon --active` → l'ESP32 apparaît (`BLECTF_268A`)
      *(validé matériel 2026-12-01 ; `recon` passif OK une fois experimental activé)*
- [x] `python ble_tools.py recon AC:EB:E6:DA:26:8A --active` → détail des annonces
      *(validé matériel 2026-12-01 : type d'adresse classifié « public », UUID
      0x00ff rangé en 16 bits, tx power -21 dBm ; branches random/appearance/32-128
      bits testées en unitaire)*
- [x] `python ble_tools.py info AC:EB:E6:DA:26:8A` → table GATT (services, chars, props)
      *(validé matériel 2026-12-01 ; corrige un crash `tabulate` sous tabulate 0.9.0)*
- [x] `python ble_tools.py read AC:EB:E6:DA:26:8A 0x29` → lit le score
      *(validé via `shell` 2026-12-01 → `Score:15/20`)*
- [x] `python ble_tools.py listen AC:EB:E6:DA:26:8A 0x3f -t 8` → souscription OK,
      écoute puis sortie propre *(validé 2026-12-01 ; pas de notif spontanée sur
      cette épreuve, le mécanisme d'écoute fonctionne sans crash)*
- [ ] `python ble_tools.py write AC:EB:E6:DA:26:8A 0x2b -d "test"` → écriture acceptée
      (handle submit, pas un flag)

## 2. audit — escalade par niveaux

- [ ] `python ble_tools.py audit passif AC:EB:E6:DA:26:8A` → bannière 🟢, écoute
      advertising, **aucune connexion** ouverte
- [ ] `python ble_tools.py audit actif AC:EB:E6:DA:26:8A` → bannière 🟡, scan
      actif (`SCAN_REQ`), toujours pas de connexion
- [x] `python ble_tools.py audit gatt AC:EB:E6:DA:26:8A` → chaque char classée
      (clair / protégé, mapping erreurs ATT : 0x05, 0x08, 0x0c, 0x0f)
      *(validé matériel 2026-12-01 : 24 en clair / 0 protégée, lecture seule)*
- [ ] `python ble_tools.py audit passif,gatt AC:EB:E6:DA:26:8A` → les deux phases
      (scan puis table GATT) à la suite *(nécessite le mode passif = BlueZ experimental)*
- [x] `python ble_tools.py audit gatt AC:EB:E6:DA:26:8A --json` → JSON par niveau
      bien formé ; bannières/`[INFO]` sur **stderr** (stdout = JSON pur)
      *(validé matériel 2026-12-01 : stdout = JSON valide (clé `gatt`), bannières stderr)*
- [x] `python ble_tools.py audit gatt AC:EB:E6:DA:26:8A --descripteurs` → section
      « descripteurs » : CCCD/User Desc/Presentation Format/Ext Props décodés
      *(validé matériel 2026-12-01 : 5 CCCD sur la cible ; JSON `gatt_descripteurs` ;
      autres décodeurs en test unitaire)*
- [ ] `python ble_tools.py audit ecriture AC:EB:E6:DA:26:8A` → **[REFUS]** (pas de
      handle) ; puis `audit ecriture AC:EB:E6:DA:26:8A 0x2b --probe-data test`
      → probe d'écriture sur le handle submit (pas un flag)

## 3. audit appairage (appairage SMP, bleak uniquement)

- [x] `python ble_tools.py audit appairage AC:EB:E6:DA:26:8A`
      → avant / appairage / après / diff des chars débloquées
      *(validé matériel 2026-12-01 : la cible n'impose aucune sécurité — 0 char
      protégée — donc BlueZ refuse l'appairage (`AuthenticationCanceled`) ; le
      tool affiche le refus enrichi sans crash, pas de diff car rien à débloquer)*
- [x] `python ble_tools.py unpair AC:EB:E6:DA:26:8A` → revient à l'état non appairé
      *(validé 2026-12-01 ; corrige un crash `AssertionError` bleak : unpair ne
      doit pas ouvrir de connexion, et « device not found » = rien à dés-appairer)*
- [ ] `sudo python ble_tools.py audit appairage <mac> --smp` → section « SMP
      (btmon) » avec méthode / SC-vs-Legacy / taille de clé. btmon exige root ;
      l'outil rajoute le site-packages --user au path (SUDO_USER) pour retrouver
      bleak sous sudo. **À faire sur un appareil qui impose SMP** (la cible CTF
      refuse l'appairage → rien à capturer). Parser unit-testé ; path-fix +
      message pas-root validés.
- [ ] `python ble_tools.py audit appairage --backend bluepy AC:EB:E6:DA:26:8A`
      → **refus enrichi** (recette `bluetoothctl`), pas de crash

## 4. Backend bluepy (optionnel, bas niveau)

- [ ] `./install.sh --with-bluepy` → compile `bluepy-helper` (libglib2.0-dev),
      `setcap` appliqué
- [ ] `python ble_tools.py doctor --backend bluepy` → `bluepy présent ✓`
- [ ] `python ble_tools.py --backend bluepy info AC:EB:E6:DA:26:8A` → table GATT
      (vérifier le mapping handles bleak vs gatttool)
- [ ] `python ble_tools.py --backend bluepy read AC:EB:E6:DA:26:8A 0x29`

## 5. Packaging global (pipx)

- [ ] `pipx install .` → commande `ble-tools` dispo hors venv
- [ ] `ble-tools doctor` → identique à la version venv
- [ ] `pipx install '.[bluepy]'` → tire bluepy (compilation C)
- [ ] `pipx uninstall ble-tools` → se désinstalle proprement

## 6. Shell interactif & options

- [x] `python ble_tools.py shell AC:EB:E6:DA:26:8A` → `info`, `read 0x29`,
      `audit gatt`, `mtu`, `quit` sur une seule connexion
      *(validé matériel 2026-12-01 : connexion unique, `info` + `read 0x29`
      (Score:15/20) + `quit` OK. ⚠️ `UserWarning` bleak « default MTU value »
      s'affiche — cosmétique, à nettoyer, cf. NEXT-SESSION)*
- [ ] `--spoof-mac` (si `btmgmt` présent) → MAC changée le temps de la commande
- [ ] `--iface hci1` (si 2e adaptateur) → bonne interface utilisée

---

### Déjà validé sous WSL (ne pas refaire)

- `doctor` branche Linux (messages/codes retour), `py_compile`.
- Build `pyproject.toml` → wheel + script console `ble-tools`.
- Résolution des deps (bleak+dbus-fast) et de l'extra `[bluepy]`.
