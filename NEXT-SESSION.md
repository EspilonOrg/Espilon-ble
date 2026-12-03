# À faire — prochaine session Claude

État au **2026-12-01**. Point de reprise rapide pour une session suivante.
Vue d'ensemble détaillée (toutes les dimensions, priorités) :
[AUDIT-COVERAGE.md](AUDIT-COVERAGE.md). Validation matérielle :
[TEST-LINUX.md](TEST-LINUX.md).

> ⚠️ **Règle CTF, non négociable.** L'utilisateur fait le CTF lui-même : **aucun
> spoiler**. Ne jamais lire/divulguer la valeur d'un handle de flag. Tout test
> qui écrit se limite aux handles **non-challenge** `0x29` (score) et `0x2b`
> (submit). Lecture seule (`recon`/`info`/`listen`/`audit passif|actif|gatt`) OK
> partout. Cible : ESP32 `AC:EB:E6:DA:26:8A` / `BLECTF_268A`.

## 0. État du dépôt

- `main` **synchro avec origin** (plus de commits en avance — l'utilisateur a
  pushé). **Ne jamais push** — c'est l'utilisateur qui push.
- Attribution commits : `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.
- **Session 2026-12-01 passée sous Linux réel** (adaptateur `hci0`, BlueZ 5.72,
  cible `BLECTF_268A` à portée). Deux bugs de terrain corrigés :
  1. **Scan passif Linux** : `recon` passe maintenant des `or_patterns` catch-all
     (exigés par BlueZ) ; diagnostic clair quand le mode expérimental manque ;
     `doctor` signale l'état du mode expérimental. ⚠️ Le passif reste indisponible
     tant que `Experimental = true` n'est pas activé dans `main.conf`.
  2. **Crash `tabulate`** : `info`/`report` plantaient sous tabulate 0.9.0
     (`preserve_whitespace` n'est pas un kwarg → global `PRESERVE_WHITESPACE`).
  3. **Crash `unpair`** : `AssertionError` bleak (unpair ouvrait une connexion
     inutile ; `client.unpair()` démonte le bus → `async with` casse). Exécuté
     hors connexion ; « device not found » traité comme « rien à dés-appairer ».
- Francophone. Backend par défaut : **bleak** (Windows + Linux). bluepy = legacy
  Linux bas niveau (nécessite `sudo`).

## 1. À finir tout de suite (reste de la tâche en cours)

- [x] **`audit appairage` validé sur l'ESP32** (Linux/BlueZ, 2026-12-01). La
      cible BLE CTF n'impose **aucune sécurité** (0 char protégée), donc BlueZ
      refuse l'appairage (`AuthenticationCanceled`) : chemin de refus enrichi OK,
      pas de crash, pas de diff (rien à débloquer). `unpair` ensuite = état
      restauré (et corrigé, cf. §0). **Reste à tester sur un appareil qui
      impose réellement SMP** pour voir le diff « avant/après » non vide, et sous
      `--backend bluepy` (refus enrichi attendu).
- [ ] Reste de [TEST-LINUX.md](TEST-LINUX.md) (sections 0, 4, 5, 6) : seulement
      faisable sur une **vraie machine Linux avec adaptateur BT** (WSL n'a pas de
      contrôleur). `doctor`, backend bluepy, packaging pipx, shell interactif.

## 2. Roadmap (priorisée dans AUDIT-COVERAGE.md)

**P1 (cœur) :**
- [x] **Infos de pairing SMP** (fait 2026-12-01) : `audit appairage --smp` lance
      `btmon` en arrière-plan pendant l'appairage (capture **locale**, pas de
      sniffer radio) et parse les PDU SMP → méthode (Just Works / Passkey /
      Numeric Comparison), LE Secure Connections vs Legacy, taille de clé,
      bonding, IO capabilities. Helpers : `_parse_smp_text`, `_smp_method`,
      `_smp_summary`, `_capture_smp`. Clé JSON `appairage.smp`. `doctor` signale
      btmon. **Linux uniquement.**
      ⚠️ **Lancer toute la commande en `sudo`** (btmon exige root). Piège
      rencontré 2026-12-01 : `sudo python` casse l'import bleak du site
      `~/.local` → corrigé par `_add_sudo_user_site()` (en tête de fichier), qui
      rajoute le site-packages de `SUDO_USER` au path quand euid==0. (On a
      d'abord tenté « n'élever que btmon » via sudo enfant : abandonné — un btmon
      root ne peut pas être arrêté proprement par un outil non-root, et le cache
      sudo n'est pas fiable entre deux appels.)
      **Pas validé bout-en-bout** : la session Claude n'a pas de tty/mdp sudo, et
      la cible CTF refuse l'appairage → aucun échange SMP. Le **parser est
      unit-testé** (SC Just Works, Legacy Passkey, SC Numeric Comp, échec) ; le
      **path-fix sudo + message pas-root** sont validés. **À refaire** dans un
      vrai terminal : `sudo python3 ble_tools.py audit appairage <mac> --smp` sur
      un appareil qui impose réellement SMP, pour valider le parse réel.
- [x] **Audit au niveau descripteur** (fait 2026-12-01) : `audit gatt --descripteurs`
      énumère et lit (lecture seule) les descripteurs de chaque caractéristique et
      décode CCCD (0x2902), User Description (0x2901), Presentation Format (0x2904),
      Extended Properties (0x2900). Section « descripteurs » + clé JSON
      `gatt_descripteurs`. Helpers : `decode_cccd`, `decode_presentation_format`,
      `decode_ext_properties`, `decode_descriptor`. Validé : 5 CCCD sur la cible +
      branches en test unitaire. Le texte des User Description est gated par `--values`.
- [x] **Décodage complet des AD structures** advertising (fait 2026-12-01) :
      `recon <mac>` affiche le **type d'adresse** classifié (public / random
      statique / RPA / NRPA), l'**appearance** décodée, les **UUIDs groupés par
      largeur** (16 / 32 / 128 bits), flags, tx power, service/manufacturer data.
      Helpers : `classify_address`, `decode_appearance`, `categorize_uuids` ;
      appearance aussi côté bluepy (AD type 0x19). Branches testées en unitaire.
      *Reste :* enrichir `APPEARANCE_CATEGORIES` (table partielle) si besoin.

**Interface web** (nouveau, 2026-12-01) :
- [x] **`ble_web.py` + `ble_web.html`** : serveur aiohttp local (127.0.0.1) qui
      pilote le moteur bleak depuis le navigateur — scan, connexion, arbre GATT,
      read/write (hex|ascii), **s'abonner à TOUT** (force, ignore les flags
      annoncés), notifications **live via SSE**. Réutilise `scan_bleak`,
      `_gatt_structure`, `resolve`, `classify_address`, etc. Dép. optionnelle
      `aiohttp` (`pip install '.[web]'`). Validé sur matériel : scan 79 appareils,
      connexion BLECTF, GATT 25 chars, read `Score:15/20` (hex+ascii), write
      ascii+hex, abonnement à TOUT (6 ok / 19 refusés proprement), SSE live OK.
      ⚠️ 127.0.0.1 seulement (lecture+écriture sans auth). **Reste** : packaging
      pipx (le .html n'est pas embarqué, lancer depuis le dépôt) ; voir en vrai
      les notifs défiler (déclencheur = résolution d'épreuve, laissé à l'user).

**P2 (confort/profondeur) :**
- [x] **Polish** (fait 2026-12-01) : `UserWarning` bleak « Using default MTU
      value » masqué via `warnings.filterwarnings` (près des imports). Vérifié :
      `shell`/`info` sortent propres.
- [x] **`brute --lengths`** (fait 2026-12-01) : teste la robustesse d'une écriture
      en variant la **longueur** du payload (0, 1, MTU-3, >MTU, 512, 513…, +
      longueur actuelle) avec annotation des bornes et **détection crash/
      déconnexion**. `--max-len N` plafonne (défaut 513). Handle obligatoire
      (pas d'écriture de masse). Validé sur 0x2b/`--max-len 60` (8 longueurs,
      0 déco). Reste : tester l'overflow réel (512/513) quand OK pour risquer un
      crash de la cible. Helpers : `brute_lengths`, `_length_candidates`,
      `_length_note`.
- [x] `report --format html` (fait 2026-12-01) : rapport autonome HTML (CSS
      inline, thème clair/sombre auto), mêmes sections que le MD + enrichi (type
      d'adresse classifié, UUIDs par largeur, verdicts colorés). Helpers
      `_report_html`, `_REPORT_CSS`. Validé : HTML bien formé sur la cible.
- [x] `report --pair` (fait 2026-12-01) : appaire puis ré-audite, ajoute une
      section « Appairage (SMP) » au rapport (md/json/html) avec les chars
      débloquées par le lien chiffré ; `--smp` optionnel (capture btmon). ⚠️
      `--pair` n'est plus lecture seule (bonding). `pair()` renvoie désormais un
      bool. Helper `_report_pairing`. Validé : section « refusé » sur la cible.
- [x] `listen` multi-caractéristiques (fait 2026-12-01) : `listen <mac> 0x3f 0x47
      0x44` s'abonne à plusieurs handles (et `--uuid` répétable) sur une seule
      connexion ; chaque notif préfixée de son handle. Rétro-compatible (1 handle).
      Helper `add_listen_targets`, `listen()` multi. Validé CLI + shell.

**Énumération (nouveau, 2026-12-03) :**
- [x] **`audit sweep`** : niveau d'audit = balayage ATT brut par handle (bluepy)
      qui révèle les attributs **cachés** (hors découverte GATT), classés par code
      d'erreur ATT (lisible / protégé 0x02·0x05·0x0f / vide 0x0a·0x01), cachés
      marqués ⚠️ CACHÉ. **Intégré à `audit`** (plus de commande standalone) et
      **force bluepy automatiquement**. Helpers `_sweep_run`, `_sweep_print`,
      `_sweep_classify`, `_known_handles`. Web : `/api/sweep` + bouton 🔍 Sweep.
      **VALIDÉ END-TO-END** (2026-12-03) sur BLECTF : `audit sweep -r 0x0001-0x0060`
      → 63 lisibles, 1 protégé, **0 CACHÉ**, 32 vides (table 100 % standard).
      bluepy marche **sans sudo** ici (setcap sur bluepy-helper). Fix au passage :
      `bluepy_backend._discover` tolère `getDescriptors` levant 0x0a (plage vide).
      ⚠️ si setcap absent → relancer en sudo.
      ⚠️ **Correction 2026-12-03 (faux positifs)** : la 1re passe annonçait « 3
      CACHÉS » À TORT — c'étaient les **déclarations de service** (0x0001/0x1801,
      0x0014/0x1800, 0x0028/0x00ff), parfaitement découvertes. `_known_handles`
      oubliait les handles de service. Corrigé : recense `svc.handle` + utilise le
      **vrai** `value_handle` bluepy (fini les « valeur supposée »). Re-sweep = 0
      caché. Leçon : toujours recouper un « caché » avec une lecture brute avant
      de conclure.
- [x] **`read --brut` + désambiguïsation de handle** (fait 2026-12-03) : `read`
      résout désormais déclaration↔valeur par la règle GATT (`valeur = décl+1`,
      Core Vol 3 Part G §3.3) au lieu de refuser « ambigu » — `resolve()` renvoie
      le bon attribut et dit lequel. Nouveau `read <mac> <handle> --brut/--raw` :
      lecture **ATT brute par numéro** (force bluepy), lit n'importe quel handle
      **même caché** (sweep), décode une déclaration `0x2803` (props/UUID/pointeur)
      et **suit le pointeur** pour lire la valeur. Helpers `_decode_char_declaration`,
      `_props_from_byte`, `read_raw`, `_raw_read_handle`. ⚠️ handle **avant** le flag
      (limitation argparse). VALIDÉ sur BLECTF : 0x3b→décl ff0a→0x3c, 0x37→décl
      ff08→0x38, ambiguïté 0x3a→valeur de ff09 levée. Constat terrain : 0x3a
      annonce `W` only (props 0x08) mais est **lisible** → divergence annoncé↔réel.

**P3 / ultérieur :**
- [ ] Accès bas niveau (HCI brut / mgmt, PHY, paramètres de connexion) — cf.
      mémoire : lib maison possible (scapy/D-Bus/btmgmt), **pas bluepy**.
- [ ] **Bluetooth Classic** (SDP, RFCOMM, profils) : pile séparée, phase
      ultérieure. Pas du BLE.

## 3. Hors scope « client GATT » (à orchestrer, pas réimplémenter)

Sniffing radio (nRF52840 / Ubertooth + Wireshark), MITM actif, capture/crack
SMP : nécessitent du **matériel dédié**. L'outil peut documenter/lancer, pas
remplacer. Détail dans AUDIT-COVERAGE.md §J.

## 4. Repères d'architecture (pour reprendre vite)

- Fichier unique : `ble_tools.py` (~1760 lignes). Docs : `README.md`,
  `AUDIT-COVERAGE.md`, `TEST-LINUX.md`.
- Moteur d'escalade `audit` : constantes `AUDIT_LEVELS`, `_AUDIT_TOUT`,
  `_AUDIT_CONN`, `_AUDIT_SCAN` ; `parse_audit_levels()` ; `_audit_connected()`
  (gatt/appairage/ecriture sur une même connexion) ; bannières via
  `_audit_banner(level, as_json)` (→ stderr si `--json`).
- Les niveaux lecture (`passif`/`actif`/`gatt`) n'émettent/écrivent jamais ;
  seul `ecriture` modifie l'appareil (handles obligatoires sauf `--ecrire-tout`).
