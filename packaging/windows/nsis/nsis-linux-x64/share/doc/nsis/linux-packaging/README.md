# Distribution NSIS pour Linux x86_64

Cette documentation décrit la distribution NSIS construite sur un hôte
**Linux x86_64** à partir de ce dépôt, les scripts fournis, l’utilisation de
`makensis` et les bonnes pratiques pour produire des installateurs de projets
de développement.

Pour une délégation à une IA, lire aussi
[`AI-INSTALLER-GUIDE.md`](AI-INSTALLER-GUIDE.md).

## 1. Périmètre et limites

- L’hôte d’exécution de `makensis` est **Linux x86_64**. Le binaire réel est un
  ELF 64 bits natif, sans Wine.
- Les fichiers produits sont des **installateurs Windows `.exe`** au format PE,
  générés à partir de scripts NSIS `.nsi`.
- NSIS ne produit **pas de MSI**. Pour un MSI, il faut un outil d’authoring
  dédié (WiX Toolset, par exemple). Un installateur NSIS peut éventuellement
  embarquer et lancer un MSI avec `msiexec.exe`, mais ce n’est pas un MSI natif.
- Deux architectures de sortie sont prises en charge par le script de build :
  - `x86` (défaut) : installateur NSIS 32 bits `x86-unicode`, compatible avec
    les Windows 32 et 64 bits. C’est le choix recommandé par défaut.
  - `amd64` : installateur NSIS 64 bits `amd64-unicode`.
- L’architecture de l’installateur est indépendante de l’architecture des
  fichiers embarqués : un installateur `x86` peut parfaitement déposer une
  application 64 bits.
- L’exécution des installateurs produits ne se fait pas nativement sous Linux :
  il faut Windows ou Wine pour les tester à l’exécution.

## 2. Prérequis pour reconstruire

Sur Debian/Ubuntu/Mint :

```bash
sudo apt install scons g++ python3 zlib1g-dev mingw-w64 \
  dpkg-dev fakeroot
```

Notes :

- `mingw-w64` fournit les compilateurs croisés `i686-w64-mingw32-*` (cible
  `x86`) et `x86_64-w64-mingw32-*` (cible `amd64`).
- `zlib1g-dev` fournit zlib pour `makensis` natif.
- `dpkg-deb` (paquet `dpkg`) suffit pour créer le `.deb`.
- `dpkg-dev` fournit `dpkg-shlibdeps`, utilisé pour calculer automatiquement
  les dépendances exactes du binaire natif ; en son absence, le script retombe
  sur une liste générique (`libc6`, `libgcc-s1`, `libstdc++6`, `zlib1g`).
- `fakeroot` n’est qu’un secours pour les versions de `dpkg-deb` ne
  supportant pas `--root-owner-group`.
- `NSIS Menu` n’est pas construit : c’est une interface graphique Windows.
- `zip2exe` n’est construit que si un dossier `ZLIB_W32` contenant zlib pour
  Win32 est fourni (`--zlib-w32`). Sinon il est ignoré proprement.

## 3. Démarrage rapide

Depuis la racine du dépôt :

```bash
# Construction de la distribution par défaut (hôte Linux x86_64, cible x86)
./Scripts/build-linux.sh

# Vérifier le binaire
./dist/nsis-linux-x64/bin/makensis -VERSION

# Compiler un script NSIS
./dist/nsis-linux-x64/bin/makensis /chemin/vers/projet/installer.nsi
```

Utilisation via le `PATH` :

```bash
source ./dist/nsis-linux-x64/activate.sh
makensis -VERSION
makensis /chemin/vers/projet/installer.nsi
```

Construction d’une distribution dont la cible par défaut est `amd64` :

```bash
./Scripts/build-linux.sh --arch amd64
./dist/nsis-linux-x64-amd64/bin/makensis -VERSION
```

Construction et installation d’un paquet `.deb` (Ubuntu / Linux Mint) :

```bash
./Scripts/build-linux-deb.sh
sudo apt install ./dist/nsis-linux-x64_*_amd64.deb
nsis-linux-makensis -VERSION
```

## 4. Scripts fournis

### `Scripts/build-linux.sh`

Compile NSIS avec SCons, installe la distribution dans un répertoire de sortie
et lance le test de fumée.

| Option | Description |
|---|---|
| `--out DIR` | Répertoire de sortie. Défaut : `dist/nsis-linux-x64` pour `x86`, `dist/nsis-linux-x64-amd64` pour `amd64`. |
| `--arch x86\|amd64` | Cible des stubs/plugins et cible par défaut de `makensis` (défaut : `x86`). |
| `-j N`, `--jobs N`, `-jN` | Nombre de jobs de compilation (défaut : nombre de cœurs). |
| `--zlib-w32 DIR` | Dossier zlib Win32 pour activer `zip2exe`. |
| `--clean` | Supprime les fichiers intermédiaires SCons avant le build. |
| `--no-smoke-test` | Ne lance pas le test de compilation d’un installateur. |
| `-h`, `--help` | Affiche l’aide. |

Variables d’environnement reconnues : `OUT_DIR`, `TARGET_ARCH`, `JOBS`,
`ZLIB_W32` (les options CLI ont priorité).

Fonctionnement :

1. Vérifie les outils (`scons`, `gcc`, `g++`, `python3`, compilateur MinGW de
   la cible choisie).
2. Compile et installe dans un répertoire temporaire sous `dist/`, de façon à
   ne remplacer la sortie précédente qu’en cas de succès.
3. Transforme `bin/makensis` en lanceur relocalisable et déplace le binaire
   ELF dans `libexec/makensis`.
4. Ajoute `activate.sh`, `README.txt` et copie cette documentation dans
   `share/doc/nsis/linux-packaging/`.
5. Remplace atomiquement la sortie précédente puis exécute
   `Scripts/smoke-test-linux.sh`.

Pendant le build, SCons écrit ses fichiers intermédiaires à la racine du dépôt
(`build/`, `config.log`, `.sconsign.dblite`, `.sconf_temp/`) ; ils sont ignorés
par Git. Le script `--clean` les supprime avant compilation. La distribution
finale, elle, est entièrement autonome dans le répertoire de sortie.

### `Scripts/smoke-test-linux.sh`

Compile un petit script NSIS de test avec la distribution indiquée (ou
`dist/nsis-linux-x64/bin/makensis` par défaut), puis vérifie que le fichier
produit est un PE Windows contenant un marqueur NSIS. Il ne lance pas
l’installateur.

```bash
./Scripts/smoke-test-linux.sh
./Scripts/smoke-test-linux.sh ./dist/nsis-linux-x64-amd64/bin/makensis
```

Le test utilise `MUI2`, `LogicLib`, le plugin `nsExec` et vérifie donc aussi que
les includes, stubs et plugins sont correctement trouvés.

### `Scripts/build-linux-deb.sh`

Construit un paquet Debian/Ubuntu/Linux Mint `amd64`, à partir d’une
distribution Linux x86_64 (celle-ci est construite automatiquement si elle est
absente).

```bash
./Scripts/build-linux-deb.sh
./Scripts/build-linux-deb.sh --rebuild
./Scripts/build-linux-deb.sh --version 1.0.0-1 \
  --maintainer "Mon Équipe <dev@example.com>" --out dist
```

| Option | Description |
|---|---|
| `--dist DIR` | Distribution à empaqueter (défaut : `dist/nsis-linux-x64`). |
| `--out DIR` | Dossier de sortie du `.deb` (défaut : `dist/`). |
| `--version VERSION` | Version Debian du paquet. Défaut : version de `makensis`, nettoyée, suivie de `-1` (par exemple `26-Dec-2026.cvs-1`). |
| `--package NAME` | Nom Debian du paquet (défaut : `nsis-linux-x64`). |
| `--maintainer STR` | Champ `Maintainer` du paquet (défaut : `Local Builder <nsis-linux@example.com>`). |
| `--rebuild` | Lance `Scripts/build-linux.sh` avant de créer le `.deb`. |
| `-j N`, `--jobs N`, `-jN` | Parallélisme transmis à `--rebuild`. |
| `--no-verify` | N’extrait pas et ne vérifie pas le `.deb` après création. |
| `-h`, `--help` | Affiche l’aide. |

Le script :

1. s’assure que la distribution existe (ou la reconstruit avec `--rebuild`) ;
2. copie la distribution complète dans `/usr/lib/<paquet>/` dans un bootstrap
   temporaire ;
3. installe les scripts et la documentation ;
4. calcule les dépendances dynamiques réelles avec `dpkg-shlibdeps` ;
5. produit un `.deb` compressé en gzip pour une large compatibilité ;
6. vérifie le paquet en l’extrayant dans un répertoire temporaire et en
   exécutant le smoke test avec le `makensis` extrait.

Le fichier produit est :

```text
dist/<paquet>_<version-sans-epoch>_amd64.deb
```

## 5. Paquet Debian (Ubuntu / Linux Mint)

Le paquet généré est prévu pour les machines **amd64** sous Ubuntu ou Linux
Mint (et Debian compatible). Il installe l’application sans conflit avec le
paquet Debian historique `nsis`.

### Contenu installé

```text
/usr/bin/nsis-linux-makensis          -> ../lib/nsis-linux-x64/bin/makensis
/usr/bin/nsis-linux-smoke-test        -> ../lib/nsis-linux-x64/scripts/smoke-test-linux.sh
/usr/lib/nsis-linux-x64/               # distribution autonome complète
├── bin/makensis                       # lanceur relocalisable
├── libexec/makensis                   # ELF 64 bits natif
├── etc/nsisconf.nsh
├── scripts/                           # scripts de build et de test fournis
└── share/
    ├── nsis/                          # Include, Stubs, Plugins, Contrib, Bin
    └── doc/nsis/                      # docs/exemples NSIS + packaging Linux
/usr/share/doc/nsis-linux-x64/         # README, guide IA, templates, scripts,
                                       # copyright et INSTALLED.md
```

### Installation, utilisation, désinstallation

```bash
sudo apt install ./dist/nsis-linux-x64_26-Dec-2026.cvs-1_amd64.deb
# ou, si les dépendances sont déjà présentes :
# sudo dpkg -i dist/nsis-linux-x64_26-Dec-2026.cvs-1_amd64.deb
# sudo apt-get -f install

nsis-linux-makensis -VERSION
nsis-linux-makensis mon_script.nsi
nsis-linux-smoke-test

# Pour exposer aussi la commande makensis dans le shell courant :
source /usr/lib/nsis-linux-x64/activate.sh
makensis mon_script.nsi

# Documentation installée :
less /usr/share/doc/nsis-linux-x64/README.md
less /usr/share/doc/nsis-linux-x64/AI-INSTALLER-GUIDE.md

sudo apt remove nsis-linux-x64
```

Notes :

- Les commandes `nsis-linux-makensis` et `nsis-linux-smoke-test` évitent
  d’entrer en conflit avec le paquet Ubuntu/Debian `nsis` s’il est installé.
- `activate.sh` ajoute `/usr/lib/nsis-linux-x64/bin` au `PATH`, ce qui expose
  le lanceur sous le nom `makensis` dans le shell courant.
- Les scripts de build inclus dans `/usr/share/doc/nsis-linux-x64/scripts/` et
  `/usr/lib/nsis-linux-x64/scripts/` sont fournis à titre de référence ou pour
  lancer le smoke test ; `build-linux.sh` et `build-linux-deb.sh` nécessitent
  le dépôt source NSIS complet pour reconstruire.
- **Compatibilité des dépendances** : les dépendances sont calculées sur la
  machine de build. Par exemple, un paquet construit sur Ubuntu 24.04 / Linux
  Mint 22.x déclarera `libc6 (>= 2.38)` et ne s’installera pas sur Ubuntu 22.04
  / Mint 21.x (glibc 2.35). Pour cibler une version plus ancienne d’Ubuntu ou
  de Mint, construire le paquet sur la plus ancienne version cible (machine ou
  conteneur Docker de cette version). Vérifier les dépendances avec :

  ```bash
  dpkg-deb -I dist/nsis-linux-x64_*_amd64.deb
  ```

- Le paquet ne fournit ni MSI ni installateur Linux : il installe le
  compilateur NSIS Linux qui produit des `.exe` Windows.

## 6. Arborescence de la distribution

```text
dist/nsis-linux-x64/
├── activate.sh                  # à sourcer pour ajouter bin/ au PATH
├── README.txt                   # rappel rapide
├── bin/
│   └── makensis                 # lanceur POSIX relocalisable
├── libexec/
│   └── makensis                 # binaire ELF x86_64 natif
├── etc/
│   └── nsisconf.nsh             # configuration lue par défaut
└── share/
    ├── doc/nsis/
    │   ├── Docs/                # documentation HTML NSIS d’origine
    │   ├── Examples/            # exemples NSIS
    │   └── linux-packaging/     # cette documentation et les templates
    └── nsis/
        ├── Bin/                 # outils Windows (non exécutables sous Linux)
        ├── Contrib/             # bibliothèques et contributions NSIS
        ├── Include/             # fichiers .nsh à inclure
        ├── Plugins/
        │   ├── x86-ansi/        # plugins Windows 32 bits ANSI
        │   ├── x86-unicode/     # plugins Windows 32 bits Unicode
        │   └── amd64-unicode/   # uniquement dans une distribution --arch amd64
        └── Stubs/               # stubs d’installateurs/désinstalleurs
```

Le lanceur `bin/makensis` calcule sa propre racine, définit `NSISDIR` vers
`share/nsis` et `NSISCONFDIR` vers `etc` si ces variables ne sont pas déjà
positionnées, puis exécute `libexec/makensis`. Le dossier peut donc être déplacé
ou copié sans recompilation. Si vous appelez directement `libexec/makensis`,
vous devez fournir vous-même `NSISDIR` et `NSISCONFDIR`.

## 7. Utilisation de `makensis`

Options utiles (la syntaxe utilise `-` même sous Linux) :

| Option | Rôle |
|---|---|
| `-VERSION` | Affiche la version du compilateur. |
| `-HDRINFO` | Affiche les options de compilation (chemins, defines, etc.). |
| `-V0` à `-V4` | Niveau de verbosité. |
| `-WX` | Traite les avertissements comme des erreurs. |
| `-DNAME=VALUE` | Définit une macro NSIS avant lecture du script. |
| `-Xcommande` | Exécute une commande NSIS comme si elle était dans le script. |
| `-NOCONFIG` | Ignore `nsisconf.nsh`. |
| `-NOCD` | Ne change pas le répertoire courant vers celui du `.nsi`. |
| `-INPUTCHARSET UTF8` | Force le jeu de caractères des sources à UTF-8. |
| `-Olog.txt` | Écrit la sortie de compilation dans un fichier. |
| `-` | Lit le script sur l’entrée standard. |

Exemple avec définitions :

```bash
dist/nsis-linux-x64/bin/makensis \
  -WX -V2 \
  -DAPP_NAME="Mon Outil" \
  -DAPP_VERSION=1.2.3 \
  -DPAYLOAD_DIR=/chemin/vers/payload \
  -DOUTFILE=/chemin/vers/sortie/MonOutil-Setup-1.2.3.exe \
  packaging/installer.nsi
```

### Chemins : hôte Linux vs runtime Windows

- Les chemins de **sources** lus par `makensis` (dans `File`, `!include`,
  `!cd`, etc.) sont des chemins Linux : utiliser `/`, avec la casse exacte du
  système de fichiers Linux.
- Les chemins de **destination** dans l’installateur (`$INSTDIR\app.exe`,
  `$SMPROGRAMS\Mon App.lnk`, clés de registre) sont des chemins Windows :
  utiliser `\`.
- Par défaut, `makensis` se place dans le répertoire du fichier `.nsi` avant de
  compiler. Les chemins relatifs de `File` et `!include` sont donc relatifs au
  dossier du script, pas au répertoire depuis lequel vous avez lancé la
  commande. Utiliser `-NOCD` pour désactiver ce comportement, ou préférer des
  chemins explicites passés par `-D`.

### Includes et plugins disponibles

Includes principaux dans `share/nsis/Include/` : `MUI2.nsh`, `LogicLib.nsh`,
`FileFunc.nsh`, `StrFunc.nsh`, `TextFunc.nsh`, `x64.nsh`, `WinVer.nsh`,
`Sections.nsh`, `nsDialogs.nsh`, `Colors.nsh`, `Library.nsh`, etc.

Plugins principaux dans `share/nsis/Plugins/<cible>/` : `nsExec`, `nsDialogs`,
`System`, `Math`, `InstallOptions`, `LangDLL`, `UserInfo`, `StartMenu`,
`NSISdl`, `AdvSplash`, `Banner`, `BgImage`, `Splash`, `VPatch`, `TypeLib`,
etc. Un appel comme `nsExec::ExecToLog` résout automatiquement le plugin dans
le sous-dossier correspondant à la cible (`x86-unicode` par défaut, ou
`amd64-unicode` dans la distribution `amd64`). Utiliser `Unicode True` dans
les scripts pour profiter de la cible Unicode.

## 8. Packager un projet de développement

### 8.1 Préparer le payload

1. Construire ou rassembler les fichiers Windows de l’application dans un
   dossier dédié, par exemple `dist/windows/payload/`.
2. Vérifier que le point d’entrée est bien un exécutable Windows (`.exe`) et
   que les DLL/données nécessaires sont présentes à côté.
3. Ne pas embarquer `.git`, caches de build, fichiers temporaires ni dépendances
   de développement inutiles.
4. Éviter les liens symboliques POSIX dans le payload : les copier/résoudre en
   fichiers réels avant packaging. Les permissions d’exécution Unix n’ont pas
   de sens dans l’installateur Windows.
5. Attention à la casse : `MonOutil.exe` et `monoutil.exe` sont deux noms
   différents sous Linux. Vérifier que les scripts NSIS référencent exactement
   les noms présents.
6. Pour les applications avec dépendances (runtime .NET, Python, Node, etc.),
   décider explicitement si le runtime est embarqué, installé par prérequis, ou
   laissé à la charge de l’utilisateur. Ne pas embarquer de runtime sans raison
   et respecter ses licences.

### 8.2 Choisir la portée d’installation

| Portée | Directives et chemins typiques | Remarques |
|---|---|---|
| Par utilisateur (recommandé pour les outils de dev) | `RequestExecutionLevel user`, `SetShellVarContext current`, `$LOCALAPPDATA\Programs\MonApp`, registre `HKCU` | Pas d’élévation UAC ; installation dans le profil utilisateur. |
| Machine entière | `RequestExecutionLevel admin`, `SetShellVarContext all`, `$PROGRAMFILES64\MonApp` ou `$PROGRAMFILES\MonApp`, registre `HKLM` | Demande UAC ; écrire uniquement dans les emplacements machine. |

Toujours appeler `SetShellVarContext` dans `.onInit` et dans `un.onInit` pour
que les variables `$SMPROGRAMS`, `$DESKTOP`, etc. correspondent à la bonne
portée. Ne pas mélanger une installation par utilisateur et des écritures
`HKLM`.

### 8.3 Points à inclure dans un installateur sérieux

- `OutFile` explicite et nom de fichier versionné ;
- `Unicode True` et `RequestExecutionLevel` cohérent avec la portée ;
- arborescence propre dans `$INSTDIR` ;
- désinstalleur `WriteUninstaller` + entrée de désinstallation dans le
  registre (`DisplayName`, `DisplayVersion`, `Publisher`, `InstallLocation`,
  `UninstallString`, `QuietUninstallString`) ;
- suppression des raccourcis et clés de registre dans la section Uninstall ;
- métadonnées de version (`VIProductVersion`, `VIAddVersionKey`) si nécessaire ;
- test de compilation avec `-WX` ;
- test fonctionnel d’installation/désinstallation sur Windows (ou Wine en CI)
  avant diffusion.

Un template complet et paramétrable est fourni dans
[`templates/dev-cli-installer.nsi`](templates/dev-cli-installer.nsi).

### 8.4 Signature de code

NSIS ne signe pas automatiquement les installateurs produits. Signer le
fichier `.exe` après sa compilation avec l’outil adapté à votre infrastructure
(`osslsigncode`, `signtool` sur Windows, etc.). La signature d’un installeur
Windows doit être faite après le packaging, pas dans le script NSIS.

## 9. Dépannage

| Symptôme | Cause probable / solution |
|---|---|
| `Error: reading stub ".../Stubs/zlib-x86-unicode"` | Le binaire est lancé sans `NSISDIR` valide ou la distribution a été déplacée sans son lanceur. Utiliser `bin/makensis` (lanceur) ou définir `NSISDIR` et `NSISCONFDIR`. |
| `Can't open include file "MUI2.nsh"` | Même cause : données introuvables. Utiliser le lanceur `bin/makensis`. |
| `Plugin not found` / `Invalid command: nsExec::...` | Cible (ANSI/Unicode ou x86/amd64) sans le plugin correspondant, ou faute de casse dans le nom. Utiliser `Unicode True` et une distribution adaptée à l’architecture cible. |
| `Error: Unable to set target ... (adequate stub not found?)` | Script demandant `Target amd64-unicode` avec une distribution `x86`, ou l’inverse. Reconstruire avec `--arch amd64` ou retirer/adapter `Target`. |
| `File: could not find file` | Chemin relatif au mauvais répertoire, séparateur `\` utilisé dans un chemin hôte Linux, ou casse incorrecte. Se rappeler que `makensis` se place dans le dossier du `.nsi` ; utiliser `/` et la casse exacte. |
| `zip2exe` absent de la distribution | Normal sans `ZLIB_W32`. Reconstruire avec `--zlib-w32 /chemin/zlib-win32`. |
| Impossible de tester l’installateur sous Linux | Les `.exe` Windows ne s’exécutent pas nativement sous Linux. Tester sur Windows ou via Wine dans une CI. |
| Besoin d’un `.msi` | Non supporté par NSIS. Utiliser WiX Toolset ou un autre outil MSI. |

## 10. Documentation associée

- [`AI-INSTALLER-GUIDE.md`](AI-INSTALLER-GUIDE.md) : guide opérationnel destiné
  à une IA qui doit générer et valider un installateur de projet.
- [`templates/dev-cli-installer.nsi`](templates/dev-cli-installer.nsi) :
  template d’installateur MUI2 paramétrable.
- Documentation NSIS officielle embarquée :
  `dist/nsis-linux-x64/share/doc/nsis/Docs/Contents.html`.
- Exemples NSIS embarqués :
  `dist/nsis-linux-x64/share/doc/nsis/Examples/`.
