# ble_tools.py

Petit outil en ligne de commande pour explorer et manipuler des périphériques
Bluetooth Low Energy (BLE). Il repose par défaut sur
[bleak](https://github.com/hbldh/bleak) et fonctionne sous **Windows**,
**Linux** et **macOS**. Sous Linux, il peut aussi utiliser
[bluepy](https://github.com/IanHarvey/bluepy) (`--backend bluepy`), qui
permet ce que bleak ne fait pas : choisir la MTU et recevoir les
notifications non annoncées.

Il a été écrit pour le BLE CTF de ce dépôt, mais marche avec n'importe quel
périphérique BLE.

**Pour aller plus loin :** [AUDIT-COVERAGE.md](AUDIT-COVERAGE.md) (carte de
couverture d'un audit BLE complet + roadmap) et
[TEST-LINUX.md](TEST-LINUX.md) (checklist de test réel sous Linux).

---

## Sommaire

- [Installation](#installation)
- [Vue d'ensemble](#vue-densemble)
- [Options globales](#options-globales)
- [Backends : bleak ou bluepy](#backends--bleak-ou-bluepy)
- [Commandes](#commandes)
  - [recon : scanner](#recon--scanner)
  - [info : lister services et caractéristiques](#info--lister-services-et-caractéristiques)
  - [read : lire](#read--lire)
  - [write : écrire](#write--écrire)
  - [listen : écouter les notifications](#listen--écouter-les-notifications)
  - [brute : essayer une plage de valeurs](#brute--essayer-une-plage-de-valeurs)
  - [audit : escalade par niveaux](#audit--escalade-par-niveaux)
  - [pair / unpair : appairage](#pair--unpair--appairage)
  - [shell : session interactive](#shell--session-interactive)
  - [report : rapport consolidé](#report--rapport-consolidé)
  - [doctor : diagnostiquer l'environnement](#doctor--diagnostiquer-lenvironnement)
- [Interface web (ble_web.py)](#interface-web-ble_webpy)
- [Handles : bleak vs gatttool](#handles--bleak-vs-gatttool)
- [Désigner une cible](#désigner-une-cible)
- [Format des valeurs](#format-des-valeurs)
- [Limites selon la plateforme](#limites-selon-la-plateforme)
- [Dépannage](#dépannage)
- [Écrire ses propres scripts](#écrire-ses-propres-scripts)

---

## Installation

Python 3.10 ou plus récent.

### Linux — script d'installation (recommandé)

Un `install.sh` **vérifie** les prérequis (Python, BlueZ, service, adaptateur,
permissions), **dit quoi installer** et **demande confirmation `[y/N]`** à
chaque étape. Il crée un venv `.venv/` dans le dépôt et y installe bleak.

```
./install.sh              # vérifie et installe (confirmation à chaque étape)
./install.sh --dry-run    # vérifie seulement, n'installe rien
./install.sh --yes        # accepte tout automatiquement
./install.sh --with-bluepy  # propose aussi le backend bluepy (optionnel)
```

Puis :

```
.venv/bin/python ble_tools.py recon
# ou : source .venv/bin/activate ; python ble_tools.py -h
```

Avec le backend **bleak** (défaut), le scan, la connexion et l'appairage
marchent **sans root**.

En cas de doute, `ble_tools.py doctor` vérifie l'environnement (Python,
backends, BlueZ, service, adaptateur) sans se connecter à rien.

### Installation globale avec pipx

Pour disposer d'une commande `ble-tools` partout (hors venv) :

```
pipx install .            # commande « ble-tools » globale
pipx install '.[bluepy]'  # + backend bluepy (Linux, compilation C requise)
ble-tools doctor
```

### Windows / macOS (ou install manuelle)

```
pip install bleak tabulate
python ble_tools.py <commande> ...
```

Sous Windows, il faut un adaptateur Bluetooth 4.0+ activé ; aucun pilote
particulier n'est nécessaire. (Sous Linux / macOS en manuel :
`python3 ble_tools.py ...`.)

### Backend bluepy (Linux, optionnel, bas niveau)

[bluepy](#backends--bleak-ou-bluepy) ne gère pas l'appairage et demande une
compilation C. `./install.sh --with-bluepy` s'en occupe, ou à la main :

```
sudo apt install libglib2.0-dev
pip install bluepy tabulate
```

bleak n'est alors pas obligatoire : sans lui, seul `--backend bluepy` marche.

---

## Vue d'ensemble

| Commande | Rôle | Connexion |
|---|---|---|
| `recon` | Scanner les appareils à portée, ou détailler les annonces d'un appareil | Non (scan passif) |
| `info` | Lister services, caractéristiques, propriétés et valeurs | Oui |
| `read` | Lire une caractéristique ou un descripteur (une fois, ou N fois avec `-n`) | Oui |
| `write` | Écrire une valeur (texte ou hex), avec écoute optionnelle | Oui |
| `listen` | S'abonner aux notifications / indications | Oui |
| `brute` | Essayer toutes les valeurs d'une plage (ou d'une wordlist) et résumer les réponses obtenues | Oui (une seule) |
| `audit` | Tester l'accès réel à chaque caractéristique et classer la réponse ATT (clair vs protégé) | Oui |
| `pair` / `unpair` | Appairer (SMP) pour chiffrer le lien, ou supprimer l'appairage ; à encadrer de deux `audit` pour comparer | Oui |
| `shell` | Session interactive : `info`, `read`, `write`, `listen`, `brute`, `audit`, `pair`, `unpair` sur une seule connexion | Oui (une seule) |
| `report` | Rapport consolidé d'un appareil (advertising + GATT + audit) en Markdown, JSON ou HTML ; lecture seule (sauf `--pair`) | Oui |
| `doctor` | Diagnostiquer l'environnement (Python, backends, BlueZ, service, adaptateur) | Non (ne se connecte à rien) |

En ligne de commande, chaque commande qui se connecte ouvre **sa propre
connexion**, fait son travail puis se déconnecte. Compter environ 1 à 3
secondes par appel. Le mode [`shell`](#shell--session-interactive) garde au
contraire la connexion ouverte entre les commandes.

### Quelle commande quand ?

Les commandes se rangent en **trois familles** :

- **Briques** — une opération BLE précise : `recon` (annonces), `info`
  (structure GATT), `read` / `write` / `listen` / `brute` (sur une
  caractéristique). C'est ce qu'on utilise pour explorer et agir pas à pas.
- **Vue pentest** — [`audit`](#audit--escalade-par-niveaux) : l'**échelle
  d'engagement** `passif → actif → gatt → appairage → écriture`, du moins au
  plus intrusif. À utiliser en interactif pour voir *ce qu'on peut faire* et *à
  quel point on est intrusif*, en montant les niveaux un à un.
- **Snapshot** — [`report`](#report--rapport-consolidé) : un **document
  consolidé** (advertising + structure + audit d'accès) en Markdown / JSON /
  HTML, pour archiver, partager ou comparer (`--diff`).

**`audit` et `report` font-ils double emploi ?** Non. Ils partagent le **même
moteur** d'audit d'accès (chaque caractéristique est lue une fois, puis classée
*clair* / *protégée*), mais avec deux intentions : `report` ≈ `recon` + `info` +
`audit gatt` empaquetés en un **livrable** lecture seule ; `audit` est la vue
**interactive et progressive**. Rien n'est refait en double dans une exécution,
et une seule connexion sert par commande.

Décider vite :

| Je veux… | Commande |
|---|---|
| voir qui est à portée | `recon` |
| voir les services / caractéristiques d'un appareil | `info` |
| lire ou écrire une valeur précise | `read` / `write` |
| suivre des notifications (une ou plusieurs) | `listen` |
| trouver une valeur par force brute, ou sonder des longueurs | `brute` (`--lengths`) |
| savoir ce qui est accessible sans puis avec appairage | `audit gatt` puis `audit appairage` |
| un rapport à garder / partager / comparer | `report` (`--format html`, `--diff`) |
| trouver des attributs **cachés** (hors découverte) | `audit sweep` (bluepy auto) |
| enchaîner plusieurs commandes sans reconnecter | `shell` |
| vérifier que l'environnement est prêt | `doctor` |

Aide intégrée :

```
python ble_tools.py -h
python ble_tools.py write -h
```

---

## Options globales

Elles se placent **avant** la commande :

```
python ble_tools.py --no-cache info AC:EB:E6:DA:26:8A
```

| Option | Description |
|---|---|
| `--backend bleak\|bluepy` | Pile BLE utilisée (défaut : `bleak`). `bluepy` n'est accepté que sous Linux, voir [backends](#backends--bleak-ou-bluepy). |
| `--connect-timeout SECONDES` | Délai maximal de connexion (défaut : 20 s). |
| `--no-cache` | Windows : ignore le cache GATT et redécouvre les services. Utile après avoir reflashé un appareil dont la table GATT a changé. |
| `--mtu N` | Avec bluepy : demande la MTU `N` à l'appareil et affiche celle qu'il accepte. Avec bleak : la MTU **ne peut pas** être choisie, l'outil affiche la MTU négociée et prévient si elle diffère de `N` (voir [limites](#limites-selon-la-plateforme)). |
| `--spoof-mac XX:XX:XX:XX:XX:XX` | **Linux uniquement.** Change temporairement l'adresse MAC de l'adaptateur (via `btmgmt`, nécessite `sudo`). |
| `--iface 0` | **Linux uniquement.** Adaptateur à utiliser : `0`, `hci0` ou `/dev/hci0` (défaut : `0`). |

---

## Backends : bleak ou bluepy

| | bleak (défaut) | bluepy (`--backend bluepy`) |
|---|---|---|
| Plateformes | Windows, Linux, macOS | **Linux uniquement** (refusé ailleurs) |
| Choisir la MTU (`--mtu`) | ❌ négociée par le système | ✅ |
| Notifications non annoncées | ❌ ignorées | ✅ reçues par `listen` / `write --listen` |
| Appairage (`pair` / `unpair`) | ✅ | ❌ (passer par `bluetoothctl`) |
| Droits | aucun | `sudo` pour `recon` (scan) ; la connexion marche sans |

```
python3 ble_tools.py read AC:EB:E6:DA:26:8A 0x29
sudo python3 ble_tools.py --backend bluepy recon
python3 ble_tools.py --backend bluepy --mtu 100 info AC:EB:E6:DA:26:8A
python3 ble_tools.py --backend bluepy shell AC:EB:E6:DA:26:8A
```

Toutes les commandes (`recon`, `info`, `read`, `write`, `listen`, `brute`,
`audit`, `shell`) et les handles (déclaration ou valeur) marchent de la même
façon avec les deux backends. Seul `pair` / `unpair` est réservé à bleak
(l'appairage bluepy passe par `bluetoothctl`).

Avec bluepy, la connexion essaie d'abord une adresse publique, puis
aléatoire. Pour `listen` sur une caractéristique sans `N` / `I`, aucun
abonnement n'est écrit : l'outil affiche simplement ce que l'appareil envoie
sur ce handle.

---

## Commandes

### recon : scanner

Sans adresse : liste tous les appareils vus pendant le scan, triés par signal
(RSSI) décroissant.

```
python ble_tools.py recon
python ble_tools.py recon -t 5 -u --full
```

| Option | Description |
|---|---|
| `-t`, `--timeout` | Durée du scan en secondes (défaut : 10). |
| `-u`, `--hide-unknown` | Masquer les appareils sans nom. |
| `--full` | Ajouter les colonnes Type d'adresse (public / random) et Connectable. |
| `--active` | Scan **actif** (émet des `SCAN_REQ`) au lieu du passif par défaut. |

Par défaut, `recon` fait un **scan passif** : il se contente d'écouter les
annonces, sans rien émettre. `--active` envoie des `SCAN_REQ` pour solliciter
un `SCAN_RSP` — utile quand le **nom complet** ou des données en plus n'arrivent
que dans la réponse de scan. En contrepartie, le scan actif **émet** des paquets
que la cible reçoit (moins discret). *(bleak uniquement ; `--backend bluepy`
scanne toujours en actif. Sous Linux/BlueZ, le mode passif passe par l'API
Advertisement Monitor et exige que BlueZ tourne en **mode expérimental**
(`Experimental = true` dans `/etc/bluetooth/main.conf` puis redémarrage du
service) ; sinon `recon` l'indique et bascule sur `--active`. `doctor` montre
l'état du mode expérimental.)*

Avec une adresse : détaille les paquets d'annonce (advertising) de cet appareil.

```
python ble_tools.py recon AC:EB:E6:DA:26:8A
```

```
Adresse       : AC:EB:E6:DA:26:8A
Nom           : BLECTF_268A
Type d'adresse: public (assignée IEEE / OUI constructeur)
Connectable   : True
Flags         : LE General Discoverable Mode, BR/EDR Not Supported
Appearance    : -
RSSI          : -32 dBm
TX power      : -21 dBm
UUIDs service :
  - 16 bits : 0x00ff (custom)
```

Les structures AD sont décodées :

- **Type d'adresse** : `public` (assignée IEEE/OUI) ou `random`, avec son
  sous-type déduit des 2 bits de poids fort — **statique**, **résoluble (RPA)**
  ou **non-résoluble (NRPA)**.
- **Appearance** (AD type `0x19`) : décodée en catégorie lisible (téléphone,
  montre, capteur de fréquence cardiaque…) quand l'appareil l'annonce.
- **UUIDs de service** groupés par largeur : **16 / 32 / 128 bits** (les UUID
  128 bits propriétaires affichés en entier).

Le nom affiché ici est celui **annoncé** dans l'advertising. Il peut différer
du *Device Name* exposé dans le serveur GATT (caractéristique `0x2A00`, visible
avec `info`).

Si l'appareil émet des *manufacturer data*, le **Company ID** (16 bits) est
résolu en nom de fabricant à partir d'une table BT SIG courante (Apple,
Samsung, Microsoft, Espressif, Google…) ; un ID hors table est marqué
`inconnu` plutôt que deviné :

```
Manufacturer 0x004c (Apple, Inc.) : 1006411da6d49d68
Manufacturer 0x05a7 (inconnu) : 3c3b5810f0863092eb
```

La même résolution apparaît dans la section *Appareil* de [`report`](#report--rapport-consolidé).

---

### info : lister services et caractéristiques

Se connecte, énumère tout le serveur GATT et lit chaque caractéristique
lisible.

```
python ble_tools.py info AC:EB:E6:DA:26:8A
python ble_tools.py info AC:EB:E6:DA:26:8A -c --desc
```

| Option | Description |
|---|---|
| `-c`, `--compact` | Tableau compact, sans ligne de séparation entre les caractéristiques. |
| `--desc` | Afficher aussi les descripteurs (CCCD, User Description...). |
| `--all` | UUID complets sur 128 bits et valeurs non tronquées. |

Exemple (`-c`) :

```
╭──────────────────────────┬───────────────────────────────────┬────────┬──────────┬─────────────┬──────────────────────╮
│ Service                  │ Caractéristique                   │ Handle │ gatttool │ Props       │ Valeur               │
├──────────────────────────┼───────────────────────────────────┼────────┼──────────┼─────────────┼──────────────────────┤
│ 0x1801 Generic Attribute │ 0x2a05 Service Changed            │ 0x0002 │ 0x0003   │       I     │                      │
│ 0x1800 Generic Access    │ 0x2a00 Device Name                │ 0x0015 │ 0x0016   │ R           │ ...                  │
│                          │ 0x2a01 Appearance                 │ 0x0017 │ 0x0018   │ R           │ 0000                 │
│ 0x00ff (custom)          │ 0xff01 (custom)                   │ 0x0029 │ 0x002a   │ R           │ Score:0 /20          │
│                          │ 0xff02 (custom)                   │ 0x002b │ 0x002c   │ R W         │ Write Flags Here     │
│                          │ 0xff0c (custom)                   │ 0x003f │ 0x0040   │ R W N       │ ...                  │
│                          │ 0xff0e (custom)                   │ 0x0044 │ 0x0045   │ R W   I     │ ...                  │
╰──────────────────────────┴───────────────────────────────────┴────────┴──────────┴─────────────┴──────────────────────╯
Props : R=read  W=write  N=notify  I=indicate  B=broadcast  X=extended-properties
```

Lecture des colonnes :

- **Service / Caractéristique** : UUID court suivi de son nom officiel (table
  du Bluetooth SIG fournie par bleak). Les UUID propriétaires sont marqués
  `(custom)`. Avec `--all`, l'UUID complet est affiché en dessous.
- **Handle** : handle bleak (déclaration de la caractéristique).
- **gatttool** : handle de la *valeur*, celui qu'utilisent gatttool, bluepy et
  la plupart des tutoriels (voir [Handles](#handles--bleak-vs-gatttool)).
- **Props** : propriétés de la caractéristique, une lettre par propriété, à
  position fixe pour que les lettres restent alignées d'une ligne à l'autre.
  La légende sous le tableau ne liste que les propriétés présentes sur
  l'appareil.

  | Lettre | Propriété | Signification |
  |---|---|---|
  | `R` | read | Lecture possible |
  | `W` | write | Écriture avec réponse (Write Request) |
  | `w` | write-without-response | Écriture sans réponse (Write Command) |
  | `N` | notify | Peut envoyer des notifications |
  | `I` | indicate | Peut envoyer des indications (avec accusé de réception) |
  | `B` | broadcast | Diffusion |
  | `S` | authenticated-signed-writes | Écritures signées |
  | `X` | extended-properties | Propriétés étendues (descripteur `0x2900`) |
  | `r` | reliable-write | Écriture fiable |
  | `a` | writable-auxiliaries | Auxiliaires inscriptibles |

- **Valeur** : valeur lue, en texte si elle est imprimable, sinon en hex.
  Tronquée avec `…` pour tenir dans la largeur du terminal ; `--all` l'affiche
  en entier.

Les services standards présents sur presque tous les appareils :

| UUID | Nom | Contenu |
|---|---|---|
| `0x1800` | Generic Access | `0x2A00` Device Name, `0x2A01` Appearance, parfois `0x2A04` (paramètres de connexion), `0x2AA6` (Central Address Resolution) |
| `0x1801` | Generic Attribute | `0x2A05` Service Changed |

Le descripteur `0x2902` (**CCCD**, Client Characteristic Configuration) active
ou coupe les notifications (`0100`) et indications (`0200`) d'une
caractéristique. `0000` = rien d'activé.

---

### read : lire

```
python ble_tools.py read AC:EB:E6:DA:26:8A 0x29
python ble_tools.py read AC:EB:E6:DA:26:8A --hex 29
python ble_tools.py read AC:EB:E6:DA:26:8A --uuid 0000ff01-0000-1000-8000-00805f9b34fb
python ble_tools.py read AC:EB:E6:DA:26:8A 0x29 -n 1000
python ble_tools.py read AC:EB:E6:DA:26:8A 0x3b --brut      # lecture ATT brute : valeur seule
python ble_tools.py read AC:EB:E6:DA:26:8A 0x3b --brut -v   # + décodage (déclaration, CCCD...)
```

Le handle peut être celui de bleak ou celui de gatttool, ou celui d'un
descripteur (voir [Désigner une cible](#désigner-une-cible)). Les deux numéros
d'une caractéristique (déclaration et valeur) sont acceptés : l'outil résout
l'un vers l'autre par la règle GATT (**la valeur suit toujours la déclaration**,
`handle_valeur = handle_déclaration + 1`) et indique ce qu'il a lu.

| Option | Description |
|---|---|
| `-n`, `--count N` | Lire N fois **sur la même connexion** (défaut : 1). |
| `--brut` / `--raw` | **Lecture ATT brute par numéro de handle** (force bluepy, Linux). Contourne la découverte GATT : lit *n'importe quel* handle, **même caché** (ceux révélés par `audit sweep`). Par défaut, affiche **seulement la valeur** du handle demandé. ⚠️ Le handle doit venir **avant** `--brut` (ou via `--hex`) — limitation argparse. |
| `-v`, `--verbose` | Avec `--brut` : **décode l'attribut lu**. Si c'est une déclaration `0x2803`, affiche props/UUID/pointeur et **suit le pointeur** pour lire aussi la valeur. Si c'est un **CCCD `0x2902`** (ou un autre descripteur), le nomme et indique **à quelle caractéristique** il se rattache, en décodant la valeur du CCCD. Le type (UUID) et le rattachement viennent de la **table GATT** (Find Information) : une lecture ATT ne renvoie jamais que la valeur. |

Par défaut, `--brut` lit juste la valeur — un handle caché, par exemple :

```
$ python ble_tools.py read AC:EB:E6:DA:26:8A 0x3b --brut
0x003b : 0a 3c 00 0a ff   →   LE ...
```

Avec `-v`, une **déclaration** est décodée et sa valeur suivie :

```
$ python ble_tools.py read AC:EB:E6:DA:26:8A 0x3b --brut -v
0x003b : 0a 3c 00 0a ff   →   LE ...
  └─ déclaration 0x2803 : caractéristique 0xff0a, props R/W, valeur à 0x003c.
  → lecture de la valeur à 0x003c :
0x003c : Brute force my value 00 to ff
```

Et un **CCCD** est reconnu et rattaché à sa caractéristique (sinon, une
lecture brute n'affiche que `00 00`, sans dire que c'est un CCCD) :

```
$ python ble_tools.py read AC:EB:E6:DA:26:8A 0x46 --brut -v
0x0046 : 00 00   →   LE 0 · BE 0
  └─ CCCD (0x2902) de la caractéristique 0xff0e (@0x0044).
     valeur = désactivé (off) (01 00 = notif, 02 00 = indic, 03 00 = les deux, 00 00 = off).
```

Avec `-n`, l'outil affiche la première valeur, puis chaque **changement** de
valeur avec le numéro de la lecture, un compteur de progression, et pour
finir la dernière valeur :

```
Lecture 1 : Score:9 /20
  ... 50/60
60 lectures en 2.7s. Dernière valeur : Score:9 /20
```

Compter environ 45 ms par lecture sous Windows, soit ~45 s pour 1000 lectures.
Relancer l'outil 1000 fois coûterait 1000 connexions (20 à 50 minutes).

---

### write : écrire

```
python ble_tools.py write AC:EB:E6:DA:26:8A --hex 2b -d "du texte"
python ble_tools.py write AC:EB:E6:DA:26:8A --hex 35 -d 07 --hex-data
python ble_tools.py write AC:EB:E6:DA:26:8A --hex 3f -d test --listen -t 10
```

| Option | Description |
|---|---|
| `-d`, `--data` | **Obligatoire.** Donnée à écrire, envoyée en UTF-8 par défaut. |
| `--hex-data` | La donnée est en hexadécimal : `-d 07`, `-d c9`, `-d 0100`, `-d 48656c6c6f`. |
| `--no-response` | Écriture *sans réponse* (Write Command). L'appareil doit annoncer la propriété `w`, sinon le système peut refuser. |
| `--listen` | S'abonner aux notifications **avant** d'écrire, puis les afficher. |
| `-t`, `--timeout` | Avec `--listen` : durée d'écoute en secondes (`0` = jusqu'à Ctrl+C, défaut). |

Texte ou hex : `-d 07` envoie les deux caractères ASCII `0` et `7`
(octets `30 37`), alors que `-d 07 --hex-data` envoie l'octet `0x07`.

Pourquoi `--listen` plutôt que `listen` ? Sur beaucoup d'appareils (dont le
CTF), c'est l'écriture qui déclenche l'envoi des notifications. Avec
`write --listen`, l'abonnement est en place avant l'écriture, donc rien n'est
perdu. Lancer `listen` puis `write` dans deux commandes séparées ne marche pas :
ce sont deux connexions différentes (en mode `shell`, la connexion est la même,
mais l'écoute est bloquante : `write --listen` reste la bonne méthode).

Écrire sur un handle de descripteur (par exemple un CCCD) est possible :
l'outil le détecte et utilise une écriture de descripteur.

---

### listen : écouter les notifications

```
python ble_tools.py listen AC:EB:E6:DA:26:8A 0x3f
python ble_tools.py listen AC:EB:E6:DA:26:8A 0x3f 0x47 0x44 -t 30   # plusieurs d'un coup
python ble_tools.py listen AC:EB:E6:DA:26:8A --uuid 0000ff0c-0000-1000-8000-00805f9b34fb
```

S'abonne aux notifications ou indications d'**une ou plusieurs** caractéristiques
(plusieurs handles et/ou `--uuid` répétable) sur **une seule connexion**, et les
affiche au fil de l'eau — chaque ligne est préfixée du handle d'origine :

```
📡 Écoute de 3 caractéristique(s) : 0x003f, 0x0047, 0x0044... (Ctrl+C pour quitter)
[0x003f] Notification : ...
[0x0044] Notification : ...
```

| Option | Description |
|---|---|
| `-t`, `--timeout` | Durée d'écoute en secondes (`0` = jusqu'à Ctrl+C, défaut). |

Si la caractéristique n'annonce ni `N` ni `I`, l'outil prévient : le système
refuse de s'y abonner. Même chose si elle annonce `N` / `I` mais n'a pas de
CCCD (descripteur `0x2902`) : il n'y a nulle part où écrire l'abonnement. Dans
ces deux cas, avec `--backend bluepy` sous Linux, l'outil écoute quand même
les notifications non sollicitées. Donner le handle du CCCD fonctionne aussi, l'outil
remonte à sa caractéristique.

---

### brute : essayer une plage de valeurs

```
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a -q
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a -b 2 -r 0-65535 -q
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a -w mots.txt --check 0x29
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a --match "^OK" --stop
```

Ouvre **une seule connexion**, puis **essaie toutes les valeurs** : pour
chacune, écrit sur la cible, relit (la cible, ou `--check`) et affiche la
réponse. Une écriture refusée est notée `[ERREUR] ...` et la boucle continue.

```
Valeur initiale de 0x0029 : Score:8 /20
Légende : ★ = réponse différente de la précédente
   0x00 -> ...
 ★ 0x01 -> ...
   ...

256 essais en 25.3s, 2 réponse(s) différente(s) :
╭──────┬──────────────────────────────────────┬─────────╮
│ Nb   │ Valeurs envoyées                     │ Réponse │
├──────┼──────────────────────────────────────┼─────────┤
│ 1    │ 0x..                                 │ ...     │
│ 255  │ 0x00, 0x01, 0x02, 0x03, …  (+249)    │ ...     │
╰──────┴──────────────────────────────────────┴─────────╯
```

- `★` marque un essai dont la réponse diffère de la précédente : c'est là
  qu'il se passe quelque chose.
- Le résumé final regroupe les essais **par réponse**, les plus rares en
  premier : une réponse obtenue par une seule valeur saute aux yeux.

| Option | Description |
|---|---|
| `-r`, `--range A-B` | Plage d'entiers, bornes incluses, décimal ou hex (défaut : `0-255`). |
| `-b`, `--bytes N` | Taille de chaque valeur en octets, big-endian (défaut : 1). |
| `-w`, `--wordlist FICHIER` | Une valeur par ligne, envoyée en texte (remplace `--range`). |
| `--hex-data` | Les lignes de la wordlist sont en hex. |
| `--check HANDLE` | Handle à relire après chaque écriture (défaut : la cible elle-même). |
| `--match REGEX` | Marque d'un `✅` les réponses (texte, ou hex si non imprimable) qui matchent. |
| `--stop` | S'arrêter au premier changement (ou au premier match avec `--match`). |
| `-q`, `--quiet` | N'afficher que les essais marqués `★`/`✅` ; le résumé reste complet. |
| `--no-response` | Write without response : plus rapide, sans accusé de réception. |
| `--delay SECONDES` | Pause entre écriture et relecture, pour un appareil lent (défaut : 0). |
| `--lengths` | **Mode bornes** : varie la *longueur* du payload au lieu de la valeur. |
| `--max-len N` | Longueur maximale testée en mode `--lengths` (défaut : 513). |

Compter environ 0,1 s par essai sous Windows (écriture avec réponse + lecture),
soit ~25 s pour 256 valeurs. `brute` est aussi disponible dans le
[shell](#shell--session-interactive).

#### `--lengths` : tests de bornes de longueur

Au lieu de balayer des *valeurs*, `--lengths` sonde la **robustesse** d'une
écriture en variant la **longueur** du payload : `0` (écriture vide), `1`, la
longueur actuelle, `MTU-3` (max en un seul paquet ATT), juste au-dessus (bascule
en *long-write*), `= MTU`, `512` (taille max d'un attribut BLE) et `513`
(au-delà). Chaque longueur est annotée, et l'outil **détecte un crash /
déconnexion** de l'appareil — révélateur d'un dépassement de buffer.

```
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2b --lengths
python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2b --lengths --max-len 60   (sans l'overflow)
```

```
╭──────────────┬──────────────────────────┬───────────╮
│ Longueur (o) │ Borne                    │ Résultat  │
├──────────────┼──────────────────────────┼───────────┤
│ 0            │ écriture vide            │ ✓ accepté │
│ 20           │ max 1 paquet ATT (MTU-3) │ ✓ accepté │
│ 512          │ max attribut BLE         │ ✓ accepté │
│ 513          │ > max attribut (512)     │ 💥 DÉCONNEXION (crash probable) │
╰──────────────┴──────────────────────────┴───────────╯
```

⚠️ `--lengths` **écrit réellement** : un handle est obligatoire (pas d'écriture
de masse) et il faut viser un handle **sûr** (ex. `0x2b` submit), jamais un
flag. Les longueurs extrêmes (`512`/`513`) peuvent **faire planter** l'appareil
— `--max-len` plafonne les tests ; baisse-le pour éviter l'overflow, un
redémarrage de la carte restaure l'état.

Attention : certaines caractéristiques acceptent l'écriture même si elles
n'annoncent que `R`. Un `brute` dessus écrase la valeur affichée (en RAM :
un redémarrage de la carte la restaure).

---

### audit : escalade par niveaux

`audit <niveaux> <mac>` : on choisit **le ou les niveaux** d'intrusivité, du
moins au plus visible pour la cible. Chaque niveau est **indépendant** —
`audit gatt` ne fait que le GATT, `audit passif` ne fait que l'écoute — et on
les **compose** avec une virgule (ordre canonique respecté) ou `tout`.

```
python ble_tools.py audit passif AC:EB:E6:DA:26:8A      (écoute advertising — aucun paquet émis)
python ble_tools.py audit actif AC:EB:E6:DA:26:8A       (scan actif SCAN_REQ — pas de connexion)
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A        (connexion + lecture des caractéristiques)
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A --descripteurs   (+ descripteurs : CCCD, user desc, presentation format…)
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A 0x29 0x2b   (seulement ces handles)
python ble_tools.py audit appairage AC:EB:E6:DA:26:8A   (audit → appairage SMP → ré-audit)
sudo python ble_tools.py audit appairage AC:EB:E6:DA:26:8A --smp   (+ capture SMP via btmon : méthode, SC/Legacy, taille de clé ; btmon exige root)
python ble_tools.py audit ecriture AC:EB:E6:DA:26:8A 0x2b --probe-data test   (probe d'écriture, handles obligatoires)
python ble_tools.py audit passif,gatt AC:EB:E6:DA:26:8A (plusieurs niveaux d'un coup)
python ble_tools.py audit tout AC:EB:E6:DA:26:8A        (passif + actif + gatt + appairage ; écriture reste explicite)
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A --json > rapport.json
```

| Niveau | Intrusivité | Ce qu'il fait |
|---|---|---|
| `passif` | 🟢 aucun paquet émis | écoute l'advertising seul (comme `recon`) |
| `actif` | 🟡 `SCAN_REQ` émis | scan actif, provoque `SCAN_RSP`, **pas de connexion** |
| `gatt` | ⚡ connexion visible | se connecte (`CONNECT_IND`) et lit les caractéristiques |
| `sweep` | 🔍 balayage ATT brut | lit chaque handle par force → révèle les attributs **cachés** (bluepy auto ; cf. [section dédiée](#audit-sweep--énumération-par-balayage-de-handles)) |
| `appairage` | 🔐 SMP | audite, **appaire**, ré-audite, montre ce que le lien chiffré débloque |
| `ecriture` | ✍️ modifie l'appareil | probe d'écriture encadré (réécrit la valeur lue) |

`tout` = `passif,actif,gatt,appairage` (l'**écriture** reste toujours à demander
explicitement). Les niveaux sans connexion (`passif`/`actif`) et ceux qui en
exigent une (`gatt`/`appairage`/`ecriture`) peuvent se mélanger : une seule
connexion est ouverte, et seulement si un niveau connecté est demandé — `audit
passif,actif <mac>` n'émet donc rien du tout.

Là où `info` affiche les propriétés que l'appareil **annonce** (R, W, N…),
le niveau `gatt` **vérifie** ce qu'on peut réellement faire sans appairage. Pour
chaque caractéristique (ou seulement les handles passés en argument), il tente
une lecture, classe la réponse, et en déduit un verdict :

- **⚠️ lisible / inscriptible en clair** — l'accès marche sans aucune sécurité.
  C'est la découverte typique d'un pentest. Un accès qui réussit alors qu'il
  n'était pas annoncé est signalé « (non annoncé !) ».
- **🔒 protégé** — l'appareil répond par un code ATT de sécurité
  (`Insufficient Authentication` 0x05, `Insufficient Encryption` 0x0f,
  `Insufficient Authorization` 0x08, `Insufficient Encryption Key Size` 0x0c) :
  il faut un lien chiffré / appairé.
- sinon, le code ATT exact est rapporté (`Read/Write Not Permitted`,
  `Request Not Supported`…), qui relève de la permission, pas de la sécurité.

Les niveaux `passif` / `actif` / `gatt` / `appairage` sont **sans écriture**
(sans danger). Seul le niveau `ecriture` modifie l'appareil : il **réécrit la
valeur lue** (le moins destructif) et, pour les caractéristiques write-only,
n'écrit que si on fournit `--probe-data`.

> ⚠️ **Écrire sur une cible inconnue est risqué** : une écriture peut déclencher
> une action, un redémarrage, un retour usine ou un passage en DFU, même en
> réécrivant la valeur lue (certaines caractéristiques sont des *commandes* où
> seul le fait d'écrire compte). Pour cette raison, `audit ecriture` **exige des
> handles explicites** et refuse d'écrire sur tout l'appareil. Pour forcer une
> écriture en masse malgré tout, il faut `--ecrire-tout`.

| Option | Effet |
|---|---|
| `[handles...]` | N'auditer que ces handles (défaut : toutes les caractéristiques) |
| `--uuid U` | Auditer la caractéristique d'UUID `U` (répétable) |
| `--probe-data D` | Donnée à écrire (niveau `ecriture`) pour les caractéristiques write-only |
| `--ecrire-tout` | Forcer le niveau `ecriture` sur **toutes** les caractéristiques (dangereux) |
| `-t, --timeout` | Durée du scan pour les niveaux `passif`/`actif` (défaut : 8 s) |
| `--values` | Afficher les valeurs lues (par défaut, seulement l'accès et la taille) |
| `--descripteurs` | Niveau `gatt` : auditer aussi les **descripteurs** de chaque caractéristique |
| `--smp` | Niveau `appairage` : capturer le **SMP** via `btmon` (Linux + `sudo`) |
| `--json` | Sortie JSON par niveau (bannières et `[INFO]` partent sur stderr) |

Avec `--descripteurs`, le niveau `gatt` énumère et lit (lecture seule) les
descripteurs de chaque caractéristique et les décode : **CCCD** (`0x2902` —
notifications/indications on/off), **User Description** (`0x2901` — texte, montré
seulement avec `--values`), **Presentation Format** (`0x2904` — type, exposant,
unité) et **Extended Properties** (`0x2900`). En JSON, ils apparaissent sous la
clé `gatt_descripteurs` (la clé `gatt` des caractéristiques reste inchangée).

**Le mode d'appairage SMP (`--smp`).** Le *mode* d'appairage (Just Works /
Passkey / Numeric Comparison, Legacy / LE Secure Connections, taille de clé) se
négocie dans **SMP**, sous le GATT : ni bleak ni bluepy n'y donnent accès
directement. Mais comme `audit appairage` fait **son propre** appairage, on peut
l'observer **localement** — sans sniffer radio — avec `--smp`, qui lance
`btmon` (le moniteur BlueZ) en arrière-plan pendant l'appairage et décode les
PDU SMP :

```
── SMP (btmon) ──
  Méthode d'appairage   : Numeric Comparison
  LE Secure Connections : oui (confirmé : Public Key/DHKey vus)
  Taille de clé négociée: 16 octets
  Bonding               : oui
  IO capabilities       : initiateur=DisplayYesNo, répondeur=DisplayYesNo
```

`btmon` ouvre la socket *monitor* du noyau et exige **root** : **lance toute la
commande avec `sudo`** (`sudo python3 ble_tools.py audit appairage <mac> --smp`),
sous **Linux**. Si `bleak` est installé en `--user` (`~/.local`), pas de
panique : l'outil rajoute automatiquement ton site-packages au path quand il
tourne sous sudo (via `SUDO_USER`), donc `bleak` reste trouvé. Si btmon manque
ou que la commande n'est pas lancée en root, l'appairage se poursuit normalement
et l'outil le signale (pas de capture SMP). En JSON, le résultat apparaît sous
`appairage.smp`. Un **sniffer radio** (nRF52840 / Sniffle) ne reste nécessaire
que pour observer l'appairage *d'autres* appareils, pas le vôtre. Le type
d'adresse (public / aléatoire), lui, est déjà donné par
[`recon`](#recon--scanner).

---

### pair / unpair : appairage

```
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A    (avant : ce qui est accessible en clair)
python ble_tools.py pair   AC:EB:E6:DA:26:8A        (appairer → lien chiffré)
python ble_tools.py audit gatt AC:EB:E6:DA:26:8A    (après : ce qui s'ouvre une fois appairé)
python ble_tools.py unpair AC:EB:E6:DA:26:8A        (revenir à l'état non appairé)
```

`pair` lance l'appairage **SMP** : l'appareil et le système négocient la méthode
(Just Works / Passkey / LE Secure Connections) et, en cas de succès, le lien
devient chiffré. C'est le complément d'[`audit`](#audit--escalade-par-niveaux) :
on audite une première fois (quelles caractéristiques répondent `🔒 protégé`),
on appaire, puis on ré-audite pour voir lesquelles s'ouvrent une fois le lien
chiffré. `unpair` supprime l'appairage/bonding et revient à l'état de départ.

> 💡 **Raccourci.** [`audit appairage`](#audit--escalade-par-niveaux) fait ces
> trois étapes en une seule commande : audit avant, appairage, ré-audit après,
> puis la liste des caractéristiques débloquées par le lien chiffré. L'appareil
> **reste appairé** à la fin — faites `unpair` pour revenir à l'état initial.

- **Backend.** L'appairage passe par **bleak** (défaut, Windows et Linux). Avec
  `--backend bluepy`, l'outil ne le gère pas et renvoie vers `bluetoothctl`.
- **Ce que l'outil ne fait pas.** La saisie d'un code (Passkey), la confirmation
  d'une invite système ou le choix de la méthode restent gérés par l'OS et
  l'appareil : l'outil lance l'appairage et rapporte seulement le résultat
  (`[OK]`, `[INFO]` non confirmé, ou `[ÉCHEC]`). Le *mode* exact négocié reste,
  comme pour l'audit, hors de portée de bleak (voir `btmon` / un sniffer).

---

### shell : session interactive

```
python ble_tools.py shell AC:EB:E6:DA:26:8A
```

Se connecte **une seule fois** puis affiche une invite où l'on tape les
commandes `info`, `read`, `write`, `listen`, `brute`, `audit`, `pair` et `unpair`, avec la même syntaxe qu'en
ligne de commande mais **sans l'adresse MAC**. Chaque commande s'exécute dans
la connexion déjà ouverte : quelques dizaines de millisecondes au lieu de
1 à 3 secondes.

```
Connecté à AC:EB:E6:DA:26:8A (MTU 500). Tapez 'help' pour l'aide, 'quit' pour sortir.
[AC:EB:E6:DA:26:8A]> read 0x29
Score:8 /20
[AC:EB:E6:DA:26:8A]> write 0x2b -d "mon flag"
Écriture réussie.
[AC:EB:E6:DA:26:8A]> read 0x99
[ERREUR] Aucune caractéristique ni descripteur au handle 0x0099
[AC:EB:E6:DA:26:8A]> listen 0x3f -t 5
📡 Écoute des notifications de 0x003f... (5s)
[AC:EB:E6:DA:26:8A]> info -c
...
[AC:EB:E6:DA:26:8A]> quit
```

Commandes propres au shell :

| Commande | Description |
|---|---|
| `help`, `?` | Résumé des commandes (`<commande> -h` pour le détail d'une commande). |
| `mtu` | MTU négociée pour la connexion. |
| `quit`, `exit`, `q` | Se déconnecter et quitter (Ctrl+Z puis Entrée sous Windows, Ctrl+D ailleurs, marche aussi). |

À savoir :

- Les options globales (`--no-cache`, `--connect-timeout`, `--mtu`, `--iface`,
  `--spoof-mac`) se placent avant `shell`, comme pour les autres commandes :
  `python ble_tools.py --no-cache shell AC:EB:E6:DA:26:8A`.
- `listen` et `write --listen` écoutent **10 s par défaut** dans le shell
  (au lieu de « jusqu'à Ctrl+C »), car Ctrl+C ferme toute la session.
  `-t 0` reste possible pour écouter sans limite.
- Une erreur (handle inconnu, argument manquant, écriture refusée) affiche
  `[ERREUR] ...` et la session continue.
- Les guillemets fonctionnent pour les valeurs avec espaces : `write 0x2b -d "a b"`.
- Si la connexion tombe, le shell le signale et s'arrête : relancer la commande.

### report : rapport consolidé

`report` enchaîne en une commande : **pré-scan advertising** → **structure
GATT** (services, caractéristiques, descripteurs) → **audit d'accès** (lecture
réelle vs annoncée, codes ATT). Il produit un document **Markdown** (défaut),
**JSON** ou **HTML**, idéal comme empreinte d'un appareil ou base de comparaison.

**Lecture seule par défaut** : il n'écrit jamais sur l'appareil, n'appaire pas,
et **n'inclut aucune valeur lue par défaut** (seulement la longueur et le verdict
d'accès) — donc pas de spoiler sur un CTF. (Exception : `--pair`, ci-dessous,
appaire réellement.)

```
python ble_tools.py report AC:EB:E6:DA:26:8A                 # Markdown sur la sortie standard
python ble_tools.py report AC:EB:E6:DA:26:8A -o device.md    # écrit dans un fichier
python ble_tools.py report AC:EB:E6:DA:26:8A --json -o d.json # format JSON
python ble_tools.py report AC:EB:E6:DA:26:8A --format html -o d.html  # page HTML autonome
python ble_tools.py report AC:EB:E6:DA:26:8A --no-scan        # sans pré-scan (plus rapide)
python ble_tools.py report AC:EB:E6:DA:26:8A --json -o base.json  # 1. baseline
python ble_tools.py report AC:EB:E6:DA:26:8A --diff base.json     # 2. quoi a changé ?
```

| Option | Rôle |
|---|---|
| `--format md\|json\|html` | Format de sortie (`--json` = raccourci pour `--format json`) |
| `-o, --output <fichier>` | Écrire dans un fichier au lieu de la sortie standard |
| `-t, --timeout <s>` | Durée du pré-scan advertising (défaut : 8 s) |
| `--no-scan` | Sauter le pré-scan (pas de section advertising) |
| `--values` | Inclure les valeurs lues — ⚠️ **peut révéler des flags CTF** |
| `--pair` | Appairer (SMP) puis ré-auditer ; ajoute la section Appairage — ⚠️ **crée un bonding** |
| `--smp` | Avec `--pair` : capturer le SMP via `btmon` (sudo + Linux) |
| `--diff <baseline.json>` | Comparer à un rapport JSON antérieur au lieu d'afficher le rapport |

**`--pair` (appairage dans le rapport).** Ajoute au rapport une section
**Appairage (SMP)** : il appaire l'appareil, ré-audite, et liste les
caractéristiques **débloquées par le lien chiffré** (comme `audit appairage`).
Avec `--smp`, il capture aussi le mode SMP via `btmon` (méthode / SC-vs-Legacy /
taille de clé ; lancer avec `sudo`, cf. [`audit`](#audit--escalade-par-niveaux)).
⚠️ `--pair` **n'est plus lecture seule** : il crée un **bonding** — `unpair`
pour restaurer l'état initial.

Le JSON contient `target` (advertising), `gatt.services[]`, `audit[]` (mêmes
enregistrements que `audit --json`) et `summary` — directement exploitable pour
un diff ou un rapport. Les valeurs ne sont présentes **que** si `--values`.

Le **HTML** (`--format html`) est une page **autonome** (CSS inline, thème
clair/sombre automatique) reprenant les mêmes sections, enrichies : type
d'adresse classifié, UUIDs groupés par largeur (16/32/128 bits) et verdicts
d'accès colorés. Pratique à ouvrir dans un navigateur ou à partager.

**`--diff` (régression / avant-après).** Un `report --json -o base.json` sert de
**baseline** ; plus tard, `report --diff base.json <mac>` rejoue l'analyse et
n'affiche **que ce qui a changé** : champs d'advertising stables (type d'adresse,
flags, UUIDs, MTU), caractéristiques **ajoutées / retirées / modifiées** (propriétés,
descripteurs), et changements d'**accès** par handle (sévérité, code ATT, taille).
Les champs volatils (RSSI, tx power, horodatage, valeurs) sont ignorés. **Code de
sortie `2`** s'il y a des différences, `0` sinon — pratique comme garde de régression
(ex. avant/après mise à jour firmware ou appairage). Honore `--format json`.

### doctor : diagnostiquer l'environnement

`doctor` vérifie que la machine est prête **sans se connecter à aucun
appareil** : version de Python, backends présents (bleak, bluepy), et — sous
Linux — BlueZ, service `bluetooth`, adaptateur détecté, blocage `rfkill`,
appartenance au groupe `bluetooth`, présence de `btmgmt`.

```
python ble_tools.py doctor
python ble_tools.py --backend bluepy doctor   # vérifie aussi la présence de bluepy
```

Chaque ligne est marquée `✓` (ok), `!` (point à surveiller) ou `✗`
(prérequis bloquant). Le code de sortie est `0` si l'environnement est prêt,
`1` s'il manque un prérequis bloquant — pratique en script ou avant une
démo. C'est le premier réflexe quand un scan ne trouve rien.

---

## audit sweep : énumération par balayage de handles

Les propriétés GATT (`R W N …`) sont **annoncées** et peuvent mentir ; les vraies
permissions ne se découvrent qu'en **essayant** et en lisant le code d'erreur
ATT. Mieux : un serveur peut avoir des attributs **cachés**, qui ne sortent pas
de la découverte GATT mais répondent quand même à une lecture directe par handle.

Le niveau **`sweep`** de l'audit lit **chaque handle** d'une plage en **ATT brut**
et classe la réponse :

- **lisible** → l'attribut existe et fuit sa valeur ;
- **protégé** → il existe mais refuse (`Read Not Permitted` 0x02, ou sécurité
  0x05/0x0f) — un `0x02` **prouve l'existence** du handle, utile en énumération ;
- **vide** (`Attribute Not Found` 0x0a / `Invalid Handle` 0x01) → rien à ce handle.

Les handles qui existent mais **n'apparaissent pas** dans la découverte GATT sont
marqués **⚠️ CACHÉ**.

```
python3 ble_tools.py audit sweep AC:EB:E6:DA:26:8A
python3 ble_tools.py audit sweep AC:EB:E6:DA:26:8A -r 0x0001-0x00ff
```

Le niveau `sweep` **force automatiquement le backend bluepy** (la lecture ATT
brute par handle n'est pas possible via bleak/BlueZ, qui ne lit que les attributs
**découverts**) — pas besoin de taper `--backend bluepy`. bluepy exige des droits
bas niveau : OK si `bluepy-helper` a le `setcap` (posé par `install.sh`), sinon
relance en `sudo`. On peut le combiner (`audit gatt,sweep`), et c'est aussi
dispo en un clic dans l'interface web (bouton **🔍 Sweep**).

---

## Interface web (ble_web.py)

Une petite **interface web locale** pilote le même moteur depuis le navigateur :
scanner, se connecter, explorer le GATT, lire/écrire (**hex ou ascii**) et voir
les **notifications en temps réel**. Pratique pour fouiller un appareil
interactivement sans retaper des commandes.

```
pip install aiohttp          # dépendance (ou : pip install '.[web]')
python3 ble_web.py           # http://127.0.0.1:8765
python3 ble_web.py --port 9000 --iface 0
```

Lancer **depuis le dossier du dépôt** (`ble_web.html` doit être à côté).

- **Scan** → liste des appareils (nom, adresse, type, RSSI, **connectabilité**
  depuis les flags), triés par signal, avec un filtre nom/adresse. Coche *actif*
  si le scan passif n'est pas dispo (cf. mode expérimental BlueZ).
- **Clic sur un appareil** → **vue globale** : un tableau de **toutes** les
  caractéristiques d'un coup (handle, nom, props, valeur, écriture, abonnement),
  sans sous-menu à déplier.
- **Lecture** : chaque valeur s'affiche en **hex + ascii**. **🔄 Lire tout**
  relit tous les handles lisibles (comme un scan GATT), fait aussi une fois à la
  connexion ; **auto 5 s** le relance en boucle pour suivre les changements.
- **Écriture** inline par ligne (format global **hex/ascii** + *avec réponse*).
- **📡 Tout** : tente `start_notify` sur **chaque** caractéristique, **même
  celles qui n'annoncent pas** notify/indicate — réflexe pentest, les flags
  peuvent mentir. Celles qui refusent sont signalées, les autres crachent leurs
  notifications (flux **SSE** temps réel).
- **Backend bluepy — notifications non sollicitées.** En bleak, s'abonner exige
  que la caractéristique annonce notify/indicate et ait un CCCD ; sinon BlueZ
  refuse. Avec **bluepy**, on peut écouter les notifications **non sollicitées** :
  l'appareil peut en émettre même sans les annoncer, et bluepy les laisse passer
  (pas de CCCD écrit). Lance alors le serveur en bluepy (Linux + `sudo`) :
  ```
  sudo python3 ble_web.py --backend bluepy
  ```
  L'abonnement tente d'abord le CCCD normal, puis **retombe sur l'écoute non
  sollicitée** — chaque ligne indique « 📡 écoute non sollicitée (bluepy) » le cas
  échéant. Le backend actif est affiché dans l'en-tête.
- **Journal** (panneau de droite) : l'historique **dans le temps** — n'y
  apparaissent que les **changements** de valeur et les **notifications**, chacun
  horodaté et tagué de son handle. La ligne du tableau **flashe** quand sa valeur
  change.
- **Clic droit = ✏️ signaler un changement** : un clic droit sur n'importe quel
  élément (bouton, champ, ligne, texte…) ouvre un menu « Décrire un changement
  ici ». On tape ce qu'on veut, et l'outil copie dans le presse-papier l'identité
  exacte du bloc (id, sélecteur, texte) + la demande — prêt à coller pour
  faire modifier l'interface.

> ⚠️ Le serveur n'écoute que sur **127.0.0.1** et permet lecture **et écriture**
> BLE **sans authentification** : ne jamais l'exposer au réseau. C'est un outil
> local de pentest.

---

## Handles : bleak vs gatttool

Dans la table GATT, une caractéristique occupe au moins deux handles :

| Handle | Contenu |
|---|---|
| N | **Déclaration** : propriétés, UUID et handle de la valeur |
| N + 1 | **Valeur** de la caractéristique |
| N + 2, ... | Descripteurs éventuels (CCCD...) |

- **bleak** désigne une caractéristique par sa **déclaration** (N).
- **gatttool, bluepy** et la plupart des writeups utilisent la **valeur** (N + 1).

Règle : **handle gatttool = handle bleak + 1**. La commande `info` affiche les
deux colonnes côte à côte.

Pour les descripteurs, il n'y a pas de décalage : les deux colonnes sont
identiques.

---

## Désigner une cible

`read`, `write` et `listen` acceptent trois façons de désigner la cible :

```
read AC:EB:E6:DA:26:8A 0x2b          # handle positionnel
read AC:EB:E6:DA:26:8A --hex 2b      # handle avec --hex (0x facultatif)
read AC:EB:E6:DA:26:8A --uuid 0000ff02-0000-1000-8000-00805f9b34fb
```

Résolution d'un handle, dans l'ordre :

1. une caractéristique déclarée à ce handle (numérotation bleak) ;
2. un descripteur à ce handle ;
3. une caractéristique dont la **valeur** est à ce handle (numérotation
   gatttool). L'outil l'indique :
   `[INFO] 0x002c est le handle de valeur de la caractéristique 0x002b`.

On peut donc recopier tels quels les handles d'un tutoriel gatttool.

Avec `--uuid`, si plusieurs caractéristiques partagent le même UUID, préférer
le handle.

---

## Format des valeurs

Les valeurs lues sont affichées :

- en **texte** si elles se décodent en UTF-8 imprimable (les `\x00` de fin
  sont retirés) ;
- sinon en **hexadécimal** (`0100`, `c9`, ...).

Une valeur vide s'affiche comme une chaîne vide.

---

## Limites selon la plateforme

| Fonction | Windows | Linux (BlueZ) | macOS |
|---|---|---|---|
| Scan, connexion, lecture, écriture | ✅ | ✅ | ✅ |
| Notifications / indications annoncées | ✅ | ✅ | ✅ |
| Notifications **non annoncées** (sans abonnement) | ❌ ignorées par le système | ❌ via bleak, ✅ avec `--backend bluepy` | ❌ |
| Choisir la MTU | ❌ négociée par Windows (souvent 500+) | ❌ via bleak, ✅ avec `--backend bluepy --mtu N` | ❌ |
| Changer la MAC de l'adaptateur (`--spoof-mac`) | ❌ | ✅ (`btmgmt`, sudo) | ❌ |
| Adresse MAC des appareils | ✅ | ✅ | ❌ (UUID opaques) |
| Services `0x1800` / `0x1801` visibles | ✅ | ✅ | ⚠️ parfois masqués |

Pour ce qui est impossible sous Windows, une machine Linux (ou un Raspberry Pi)
avec BlueZ fait l'affaire.

### Périmètre : BLE uniquement, pas de Bluetooth Classic

L'outil ne voit et ne manipule que du **BLE (LE)**. Les deux backends sont des
piles LE-only : bleak scanne via WinRT (annonceurs BLE seulement) et bluepy est
un wrapper BlueZ LE (`hcitool lescan`). Un appareil **Bluetooth Classic
(BR/EDR)** — typiquement l'audio : casque, enceinte, kit mains libres — ne
remonte donc **jamais** dans `recon`. Un appareil *dual-mode* n'apparaît que
parce qu'il annonce aussi en LE ; on le voit par sa face BLE, pas par sa face
audio. C'est cohérent avec le modèle de l'outil : le GATT (lire / écrire /
notify) est un concept BLE ; le Classic utilise des profils SDP (A2DP, HFP, HID)
et un tout autre modèle.

**Piste (non implémentée).** Couvrir le Classic demanderait une sous-commande
distincte, sous Linux uniquement, s'appuyant sur `btmgmt find` (découverte
LE + BR/EDR) ou `bluetoothctl` / `hcitool scan`, en gardant strictement séparés
le « monde BLE » (GATT) et le « monde Classic » (SDP). Ce serait presque un
second outil greffé à côté, pas une extension des commandes actuelles.

---

## Dépannage

**`Erreur : Device with address ... was not found.`**
L'appareil n'est pas à portée, est éteint, ou déjà connecté à un autre hôte
(un périphérique BLE n'accepte souvent qu'une connexion). Le vérifier avec
`recon`, fermer les autres outils connectés, ou redémarrer l'appareil.

**Les services ne correspondent pas après un reflash**
Windows met en cache la table GATT. Relancer avec `--no-cache`, ou supprimer
l'appareil dans *Paramètres > Bluetooth* s'il y a été appairé.

**`Erreur : Aucune caractéristique ni descripteur au handle 0x....`**
Le handle n'existe pas. Vérifier avec `info --desc`.

**`listen` ne reçoit rien**
Soit l'appareil n'envoie qu'après une écriture (utiliser
`write ... --listen`), soit la caractéristique n'annonce pas `N` / `I` (voir
les limites ci-dessus).

**`--backend bluepy n'est disponible que sous Linux`**
bluepy n'existe que pour BlueZ : sous Windows et macOS, rester sur bleak.

**bluepy : `scan impossible (lancer avec sudo ?)`**
Le scan bluepy demande les droits root. Lancer avec `sudo`, ou donner les
capacités à l'assistant une fois pour toutes :
`sudo setcap cap_net_raw,cap_net_admin+eip $(python3 -c "import bluepy,os;print(os.path.dirname(bluepy.__file__))")/bluepy-helper`

**Caractères bizarres dans le tableau**
La console doit être en UTF-8 pour les bordures. Sous cmd : `chcp 65001`.
Si le tableau est coupé, élargir la fenêtre ou utiliser `info -c`.

---

## Écrire ses propres scripts

Pour quelques opérations à la main, le mode [`shell`](#shell--session-interactive)
suffit. Pour en enchaîner beaucoup automatiquement, mieux vaut un script Python
qui garde **une seule connexion** ouverte : chaque appel à `ble_tools.py` coûte une
connexion complète (1 à 3 s), alors qu'une opération dans une connexion déjà
ouverte prend quelques dizaines de millisecondes.

Squelette :

```python
import asyncio
from bleak import BleakClient

ADDR = "AC:EB:E6:DA:26:8A"

async def main():
    async with BleakClient(ADDR, timeout=20) as client:
        # lecture (handle bleak)
        data = await client.read_gatt_char(0x29)
        print(data.decode(errors="replace"))

        # écriture avec réponse
        await client.write_gatt_char(0x2B, b"test", response=True)

        # notifications : s'abonner avant de déclencher
        def on_notify(sender, data):
            print("notif :", bytes(data))
        await client.start_notify(0x3F, on_notify)
        await client.write_gatt_char(0x3F, b"test", response=True)
        await asyncio.sleep(3)
        await client.stop_notify(0x3F)

asyncio.run(main())
```

Rappels :

- les handles passés à `read_gatt_char` / `write_gatt_char` sont ceux de
  **bleak** (déclaration) ;
- `response=False` (Write Command) n'est accepté que si la caractéristique
  annonce `w` ;
- `client.services` permet de parcourir services, caractéristiques et
  descripteurs ;
- `client.mtu_size` donne la MTU négociée.
