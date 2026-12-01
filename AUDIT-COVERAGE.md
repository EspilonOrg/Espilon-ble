# Couverture d'audit BLE — carte & roadmap

But : **analyser à fond un appareil BLE**. Ce document liste toutes les
dimensions d'un audit BLE, ce que l'outil couvre **aujourd'hui**, ce qu'il
reste à **développer** (priorisé), comment le **tester**, et ce qui **sort du
scope** d'un client GATT (besoin matériel/outils tiers).

- Validation de l'existant → [TEST-LINUX.md](TEST-LINUX.md)
- Stratégie backend (bleak défaut, bluepy/bas niveau) → `README.md` §Backends
- Cible de réf : BLE CTF ESP32 `AC:EB:E6:DA:26:8A` / `BLECTF_268A`.

Légende : ✅ fait · 🟡 partiel · ⬜ à faire · 🔧 besoin matériel/outil tiers.
Priorités : **P1** cœur de l'audit · **P2** confort/profondeur · **P3** avancé.

---

## A. Reconnaissance / couche advertising

| Capacité | État | Cmd / piste |
|---|---|---|
| Scan passif (nom, MAC, RSSI) — défaut | ✅ | `recon` (passif) |
| Scan actif (SCAN_REQ → SCAN_RSP) au choix | ✅ | `recon --active` |
| Détail des annonces d'un appareil | 🟡 | `recon <mac>` |
| Décodage **complet des AD structures** (flags, UUIDs 16/32/128, service data, appearance, tx power) | ⬜ P1 | parser AD structuré |
| **Type d'adresse** (public / random static / RPA / non-resolvable) | ⬜ P1 | lire depuis l'advertising |
| Lookup **Company ID** (manufacturer data) | ✅ | table BT SIG (`recon`/`report`) |
| Connectable / scannable / directed | ⬜ P2 | flags PDU |
| **RPA / rotation de MAC** (traçabilité) observée dans le temps | ⬜ P2 | scan prolongé + corrélation |
| RSSI dans le temps (proximité) | ⬜ P3 | `recon --watch` |

## B. Énumération GATT

| Capacité | État | Cmd / piste |
|---|---|---|
| Services + caractéristiques + propriétés | ✅ | `info` |
| **Descripteurs** (CCCD, user desc, presentation format…) | 🟡 | énumération complète des desc |
| Services **inclus** / secondaires | ⬜ P2 | parcours GATT complet |
| **Nommage des UUID connus** (assigned numbers) | ⬜ P2 | base UUID → nom |
| Dump GATT complet en JSON (baseline) | 🟡 | `info --json` + desc |

## C. Audit d'accès (clair vs annoncé) — **cœur**

| Capacité | État | Cmd / piste |
|---|---|---|
| Lecture réelle par char + classement | ✅ | `audit gatt` |
| Mapping erreurs ATT (0x02/03/05/08/0c/0f) | ✅ | `audit gatt` |
| Sortie JSON | ✅ | `audit gatt --json` |
| **Audit au niveau descripteur** (pas que chars) | ⬜ P1 | étendre `audit gatt` |
| **Probe d'écriture** encadré (guard-rails handles) | ✅ | `audit ecriture` (handles obligatoires, `--ecrire-tout` pour forcer) |
| Distinguer **auth vs chiffrement vs autorisation** dans le verdict | 🟡 | affiner le libellé par code ATT |
| **Diff/baseline** entre deux audits (régression, avant/après firmware) | ✅ | `report --diff baseline.json` (exit 2 si diff) |

## D. Sécurité / appairage (SMP)

| Capacité | État | Cmd / piste |
|---|---|---|
| Appairer / désappairer | ✅ | `pair` / `unpair` |
| Diff des chars débloquées par le lien chiffré | ✅ | `audit appairage` |
| Refus propre + recette `bluetoothctl` si backend sans SMP | ✅ | bluepy → message enrichi |
| **Méthode de pairing** (Just Works / Passkey / Numeric Comp / OOB) | ⬜ P1 | lire du feature exchange |
| **LE Secure Connections vs Legacy**, taille de clé négociée | ⬜ P1 | SMP pairing features |
| **IO capabilities / MITM flag** rapportés | ⬜ P2 | SMP |
| Persistance du bonding (reconnexion profite du lien) | 🟡 | vérif via ré-audit |
| Test **key size minimal accepté** (downgrade) | ⬜ P3 | négociation forcée |

## E. Notifications / indications

| Capacité | État | Cmd / piste |
|---|---|---|
| S'abonner et capturer | ✅ | `listen` |
| Décodage hex + ASCII, horodatage | 🟡 | enrichir l'affichage |
| **Multi-caractéristiques** en une session | ⬜ P2 | `listen` plusieurs handles |
| Stats de fréquence / log fichier | ⬜ P3 | `listen --log` |

## F. Surface d'écriture / fuzzing

| Capacité | État | Cmd / piste |
|---|---|---|
| Écrire une valeur (texte/hex), écoute optionnelle | ✅ | `write` |
| Balayer une plage / wordlist + résumé des réponses | ✅ | `brute` |
| **Tests de bornes** (longueur mini/maxi, MTU, overflow) | ⬜ P2 | `brute --lengths` |
| Fuzzing structuré / mutation + classement des réactions | ⬜ P3 | moteur de mutation |
| Détection de **crash/déconnexion** pendant l'écriture | ⬜ P2 | surveiller le lien |

## G. Couche basse / lien (au-delà du client GATT)

| Capacité | État | Cmd / piste |
|---|---|---|
| MTU négociée | ✅ | `shell mtu` / `--mtu` |
| **Paramètres de connexion** (interval, latency, timeout) | ⬜ P2 | lire via backend |
| **PHY** (1M / 2M / coded) | ⬜ P3 | nécessite API bas niveau |
| Data Length Extension | ⬜ P3 | bas niveau |
| **HCI brut / mgmt** pour contrôle fin | ⬜ P3 | scapy.layers.bluetooth / D-Bus / btmgmt (cf. mémoire : lib maison possible) |

## H. Identité / vie privée

| Capacité | État | Cmd / piste |
|---|---|---|
| Spoof de MAC le temps d'une commande | ✅ | `--spoof-mac` (btmgmt) |
| Choix d'interface | ✅ | `--iface hciN` |
| Analyse de la stratégie de privacy de la cible (RPA) | ⬜ P2 | cf. A |

## I. Reporting / exploitation des résultats

| Capacité | État | Cmd / piste |
|---|---|---|
| JSON sur `audit` | ✅ | `audit gatt --json` |
| **Rapport device consolidé** (advertising+GATT+audit) | ✅ | `report <mac>` (MD/JSON, lecture seule) |
| Export Markdown lisible | ✅ | `report --format md` |
| Export HTML | ⬜ P2 | `report --format html` |
| Rapport incluant `audit appairage` | ⬜ P2 | `report --pair` |
| Baseline + comparaison dans le temps | ✅ | `report --diff` ; `report --json` sert de baseline |

## J. Hors scope « client GATT » (🔧 matériel / outils tiers)

À **orchestrer**, pas réimplémenter :

- **Sniffing radio** (capturer l'air, le pairing) → nRF52840 + nRF Sniffer /
  Ubertooth + Wireshark. L'outil peut documenter/lancer, pas remplacer.
- **MITM actif** (GATTacker/btlejack-like) → matériel dédié.
- **Capture/crack SMP** (clés de pairing) → sniffer + outils crypto.
- **Bluetooth Classic** (SDP, RFCOMM, profils) → pile séparée, phase ultérieure
  (cf. direction projet). Pas du BLE.

---

## Prochaines étapes suggérées (ordre)

1. ✅ **`report <mac>`** (fait) — advertising + GATT + audit en MD/JSON, lecture
   seule. Le JSON sert de baseline pour le diff.
2. ✅ **`report --diff baseline.json`** (fait) — rejoue l'analyse et pointe les
   changements (advertising stable, GATT ajout/retrait/modif, accès par handle) ;
   code de sortie `2` si différences. Testé sous Windows contre le vrai ESP32.
3. ✅ **scan passif/actif + lookup Company ID** (fait) — `recon` passif par
   défaut, `--active` pour les `SCAN_REQ` ; manufacturer data résolue en nom de
   fabricant (table BT SIG) dans `recon` et `report`. Reste le détail des AD
   structures brutes (bleak les pré-parse) et le type d'adresse fin/RPA
   *(mieux côté Linux)*.
4. **P1 — infos de pairing SMP** (méthode, LESC vs legacy, key size) dans
   `audit appairage`. *(dépend de BlueZ ⇒ Linux)*
5. **P2** : descripteurs audités (pas que listés), multi-`listen`, bornes de
   `brute`, `report --format html`, `report --pair`.

> Repère plateforme : #4 et le type d'adresse fin demandent **Linux/BlueZ** ;
> le reste du #3 (AD structures brutes) dépend d'un accès bas niveau.

> Garde-fou CTF : tout développement se teste sur handles **non-challenge**
> (`0x29`, `0x2b`) ou en lecture seule (`recon`/`info`/`listen`/`audit passif|actif|gatt`).
> Ne jamais lire/divulguer la valeur d'un flag.
