# Guide opérationnel pour IA — générer un installateur NSIS Windows sous Linux

Ce document est conçu pour être fourni tel quel à une IA chargée de produire
des packs d’installation Windows pour des projets de développement, en
utilisant la distribution NSIS Linux décrite dans
[`README.md`](README.md).

## 1. Règles absolues

1. **Le compilateur est déjà fourni.** Utiliser le lanceur `makensis` de la
   distribution, par exemple :
   - depuis le dépôt : `dist/nsis-linux-x64/bin/makensis` (cible `x86-unicode`
     par défaut) ;
   - version 64 bits : `dist/nsis-linux-x64-amd64/bin/makensis` (cible
     `amd64-unicode` par défaut) ;
   - sur une machine où le paquet Debian est installé :
     `nsis-linux-makensis`, ou `makensis` après avoir sourcé
     `/usr/lib/nsis-linux-x64/activate.sh` (distribution et documentation
     installées sous `/usr/lib/nsis-linux-x64/` et
     `/usr/share/doc/nsis-linux-x64/`) ;
   - ou `makensis` dans le `PATH` si l’environnement a sourcé `activate.sh`.
2. **Ne pas invoquer `libexec/makensis` directement** sans définir `NSISDIR` et
   `NSISCONFDIR`. Le lanceur `bin/makensis` le fait automatiquement.
3. **Ne pas essayer de produire un `.msi` avec NSIS.** La sortie est un `.exe`
   Windows PE. Si un MSI est exigé, s’arrêter et l’expliquer ; proposer WiX
   Toolset ou l’embarquement d’un MSI préexistant lancé via `msiexec.exe`.
4. **Ne pas chercher à exécuter l’installateur produit nativement sous Linux.**
   La compilation fonctionne sous Linux, pas l’exécution de l’installateur. Ne
   jamais prétendre avoir testé l’installation réelle sans l’avoir fait sous
   Windows ou Wine.
5. **Travailler dans un dossier dédié au packaging** dans le projet, ou dans un
   dossier temporaire, et ne jamais modifier la distribution NSIS
   (`dist/nsis-linux-x64/...`) ni les fichiers sources du projet sans demande
   explicite.
6. **Vérifier la cible disponible** avant d’écrire `Target` ou de supposer une
   architecture :
   - distribution `x86` : `share/nsis/Stubs/*-x86-unicode` et
     `share/nsis/Plugins/x86-unicode/` ;
   - distribution `amd64` : `share/nsis/Stubs/*-amd64-unicode` et
     `share/nsis/Plugins/amd64-unicode/`.
   En cas de doute, lancer `makensis -HDRINFO` ou lister `share/nsis/Stubs`.

## 2. Informations à réunir avant de générer

Demander à l’utilisateur (ou déduire du projet) les éléments suivants. Si une
information manque, choisir une valeur conservatrice et **lister explicitement
l’hypothèse** dans le compte rendu final.

| Information | Exemple / valeur par défaut |
|---|---|
| Nom public de l’application | `Mon Outil` |
| Identifiant technique sans espaces | `MonOutil` |
| Version | `1.2.3` (et version numérique 4 champs pour `VIProductVersion`, ex. `1.2.3.0`) |
| Éditeur / société | `Mon Entreprise` |
| Point d’entrée Windows | `mytool.exe` ou `MonApp.exe` |
| Dossier payload Windows | `dist/windows/payload/` |
| Architecture du payload | 64 bits ou 32 bits (indépendant de l’installateur) |
| Portée d’installation | par utilisateur (défaut) ou machine entière |
| Raccourci menu Démarrer | oui par défaut, nom à confirmer |
| Raccourci bureau | non par défaut |
| Licence | chemin du fichier texte, ou aucune |
| Icône | chemin `.ico`, ou icône par défaut |
| Associations de fichiers | extensions/ProgID ou aucune |
| Prérequis / runtime | embarqué, détecté, ou installé séparément |
| Nom du fichier de sortie | `MonOutil-Setup-1.2.3.exe` |
| Signature de code | hors périmètre sauf demande explicite |

## 3. Organisation recommandée

```text
mon-projet/
├── build/                        # sorties de compilation du projet
├── dist/windows/payload/         # fichiers à embarquer (Windows)
└── packaging/
    ├── installer.nsi             # script généré
    └── assets/
        ├── LICENSE.txt
        └── app.ico
```

Le script `installer.nsi` doit rester dans le projet pour être maintenable et
reproductible. Les fichiers de sortie doivent aller dans un dossier de
distribution du projet (par exemple `dist/windows/`), pas dans le dossier de la
distribution NSIS.

## 4. Procédure de travail

### Étape 1 — Valider le payload

- Vérifier que le dossier `payload/` existe et n’est pas vide.
- Vérifier que le point d’entrée `.exe` est présent, avec la casse exacte.
- Vérifier s’il y a des liens symboliques ; les résoudre/copier en fichiers
  réels si nécessaire.
- Vérifier la présence des DLL et ressources à côté de l’exécutable.
- Ne pas embarquer de fichiers de développement inutiles (`.git`, caches,
  `node_modules` de dev, etc.) sauf demande explicite.
- Si le payload contient une application 64 bits, ne pas conclure qu’il faut
  un installateur `amd64` : un installateur `x86` peut déposer des fichiers
  64 bits. Choisir l’architecture de l’installateur selon la portée technique
  souhaitée (accès au registre 64 bits, installation dans `$PROGRAMFILES64`,
  etc.) et la disponibilité de la distribution correspondante.

### Étape 2 — Choisir la portée

**Par utilisateur (défaut recommandé pour les outils de développement) :**

- `RequestExecutionLevel user`
- `SetShellVarContext current` dans `.onInit` et `un.onInit`
- installation dans `$LOCALAPPDATA\Programs\<App>`
- registre dans `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<App>`

**Machine entière :**

- `RequestExecutionLevel admin`
- `SetShellVarContext all` dans `.onInit` et `un.onInit`
- installation dans `$PROGRAMFILES64\<App>` (ou `$PROGRAMFILES\<App>`)
- registre dans `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\<App>`
- éventuellement `SetRegView 64` pour les clés de registre 64 bits.

### Étape 3 — Générer le script `.nsi`

Partir du template fourni :

```text
share/doc/nsis/linux-packaging/templates/dev-cli-installer.nsi
```

dans la distribution (ou `linux-packaging/templates/dev-cli-installer.nsi`
dans le dépôt).

Le template accepte notamment les définitions suivantes via `-D` :

- `APP_NAME`, `APP_ID`, `APP_VERSION`, `APP_VERSION_QUAD`
- `APP_PUBLISHER`, `APP_EXE`, `APP_COPYRIGHT`
- `PAYLOAD_DIR`, `OUTFILE`
- `LICENSE_FILE` (optionnel)
- `APP_NO_STARTMENU` (défini pour ne pas créer de raccourci menu Démarrer)
- `APP_LANGUAGE` (défaut `English`, par exemple `French`)

Adapter le script si le projet a des besoins supplémentaires (fichiers de
données, services, associations, clés de registre, variables d’environnement,
etc.). Ne pas copier bêtement le template si le projet a des exigences
contraires.

**Règles de chemins dans le script :**

- Pour les fichiers lus à la compilation (arguments de `File`, `!include`,
  `!cd`) : chemins Linux avec `/`, ou chemins absolus passés par `-D`.
- Pour les chemins cibles Windows (`$INSTDIR\...`, `$SMPROGRAMS\...`, clés de
  registre) : séparateurs `\`.
- `makensis` se place par défaut dans le répertoire du `.nsi` avant de lire le
  script. Les chemins relatifs de `File` sont donc résolus depuis ce dossier.
  Préférer des chemins absolus pour `PAYLOAD_DIR` et `OUTFILE`, ou passer
  `-NOCD` pour conserver le répertoire courant.
- Respecter strictement la casse des fichiers côté Linux.

### Étape 4 — Compiler

Exemple avec la distribution `x86` par défaut :

```bash
NSIS_HOME="$PWD/dist/nsis-linux-x64"
PROJECT="$PWD/mon-projet"

"$NSIS_HOME/bin/makensis" \
  -WX -V2 \
  -DAPP_NAME="Mon Outil" \
  -DAPP_ID="MonOutil" \
  -DAPP_VERSION="1.2.3" \
  -DAPP_VERSION_QUAD="1.2.3.0" \
  -DAPP_PUBLISHER="Mon Entreprise" \
  -DAPP_EXE="mytool.exe" \
  -DPAYLOAD_DIR="$PROJECT/dist/windows/payload" \
  -DOUTFILE="$PROJECT/dist/windows/MonOutil-Setup-1.2.3.exe" \
  "$PROJECT/packaging/installer.nsi"
```

Avec la distribution `amd64` (si elle existe) :

```bash
NSIS_HOME="$PWD/dist/nsis-linux-x64-amd64"
"$NSIS_HOME/bin/makensis" -WX -V2 ... "$PROJECT/packaging/installer.nsi"
```

Choisir `-WX` pour transformer les avertissements en erreurs. Capturer le code
de sortie : un code non nul signifie que l’installateur n’a pas été produit.
Ne pas masquer la sortie complète en cas d’échec. Éviter les noms de sortie
génériques comme `Setup.exe` ou `Install.exe` : NSIS émet un avertissement de
sécurité (Windows peut charger des shims de compatibilité) qui devient une
erreur avec `-WX`. Préférer un nom préfixé par l’application, par exemple
`MonOutil-Setup-1.2.3.exe`.

### Étape 5 — Vérifier le résultat

Contrôles minimaux obligatoires :

1. Le fichier de sortie existe et est non vide.
2. Son en-tête commence par `MZ` (`4d5a` en hexadécimal) et `file` le reconnaît
   comme exécutable PE Windows, idéalement avec la mention `Nullsoft Installer`.
3. Le script a compilé sans avertissement avec `-WX`.
4. Les noms, versions, éditeur et chemins annoncés correspondent au résultat
   du script.
5. Le désinstalleur est bien généré (`WriteUninstaller` présent dans le script
   et clé de désinstallation cohérente).

Commandes de contrôle possibles :

```bash
file "$PROJECT/dist/windows/MonOutil-Setup-1.2.3.exe"
printf '%s\n' "$(od -An -tx1 -N2 "$PROJECT/dist/windows/MonOutil-Setup-1.2.3.exe" | tr -d ' \n')"
sha256sum "$PROJECT/dist/windows/MonOutil-Setup-1.2.3.exe"
```

Optionnel : lancer `Scripts/smoke-test-linux.sh` pour vérifier l’installation
du compilateur. Noter que le smoke test compile un script séparé, il ne valide
pas le script du projet.

### Étape 6 — Compte rendu final

Toujours terminer par un rapport concis contenant :

- le chemin de l’installateur généré et sa taille ;
- l’architecture cible de l’installateur (`x86-unicode` ou `amd64-unicode`) ;
- la portée (utilisateur ou machine) et le répertoire d’installation ;
- les hypothèses prises pour les informations manquantes ;
- les commandes exactes de compilation et de vérification ;
- ce qui a été vérifié et ce qui ne l’a pas été (en particulier : pas de test
  d’exécution réelle sans Windows/Wine) ;
- toute limite ou action manuelle restante (signature de code, runtime
  externe, licence, etc.).

## 5. Modèles NSIS utiles

### Installer un dossier de fichiers

```nsis
Section "Application files"
  SectionIn RO
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  File /r "${PAYLOAD_DIR}/*"
SectionEnd
```

### Créer un raccourci menu Démarrer

```nsis
CreateShortcut "$SMPROGRAMS\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
```

Le supprimer dans la désinstallation :

```nsis
Delete "$SMPROGRAMS\${APP_NAME}.lnk"
```

### Entrée « Programmes et fonctionnalités » (portée utilisateur)

```nsis
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"
WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
```

Pour une installation machine, remplacer `HKCU` par `HKLM` et vérifier que la
portée et `RequestExecutionLevel admin` sont cohérents.

### Détecter un prérequis ou une version déjà installée

Utiliser `ReadRegStr`, `ReadRegDWORD`, `IfFileExists`, `LogicLib` (`${If}`,
`${IfNot}`, `${AndIf}`, `${OrIf}`). En cas de prérequis manquant, afficher un
message clair et sortir avec `Abort` ou proposer l’installation du prérequis ;
ne pas continuer silencieusement.

### Ajouter un dossier au `PATH` utilisateur (optionnel, à faire avec prudence)

Un installateur de CLI peut ajouter `$INSTDIR` à la variable `Path` de
l’utilisateur dans `HKCU\Environment`. C’est une opération sensible : éviter les
doublons, préserver la valeur existante et retirer l’entrée à la désinstallation
seulement si elle a été ajoutée par l’installateur. Ne pas le faire par défaut
si l’utilisateur ne l’a pas demandé.

## 6. Erreurs fréquentes à ne pas commettre

- Utiliser des chemins Windows (`C:\...`, `\`) pour les fichiers sources sous
  Linux.
- Appeler `makensis` sans passer par le lanceur ou sans `NSISDIR`.
- Écrire `Target amd64-unicode` avec une distribution `x86`, ou `Target
  x86-unicode` avec une distribution `amd64`.
- Oublier `Unicode True` puis appeler un plugin attendu en Unicode.
- Installer dans `$PROGRAMFILES` sans élévation ou écrire dans `HKLM` en mode
  utilisateur.
- Oublier `SetShellVarContext` dans `.onInit` et `un.onInit`.
- Inclure des fichiers de développement inutiles ou des liens symboliques
  cassés dans le payload.
- Promettre un MSI, une signature de code ou un test d’exécution qui n’a pas
  été fait.
- Écraser ou modifier la distribution NSIS au lieu de générer les fichiers dans
  le projet.

## 7. Modèle de demande à donner à une IA

```text
Tu dois produire un installateur Windows pour le projet suivant à l’aide de la
distribution NSIS Linux fournie. Lis d’abord :
- linux-packaging/README.md
- linux-packaging/AI-INSTALLER-GUIDE.md
- linux-packaging/templates/dev-cli-installer.nsi

Projet :
- Nom : <nom public>
- Identifiant : <identifiant sans espaces>
- Version : <version>
- Éditeur : <éditeur>
- Payload Windows prêt à embarquer : <chemin du dossier>
- Point d’entrée : <fichier.exe>
- Portée : <utilisateur|machine>
- Raccourcis : <menu Démarrer oui/non, bureau oui/non>
- Licence : <chemin ou aucune>
- Icône : <chemin ou aucune>
- Prérequis : <description>
- Fichier de sortie souhaité : <chemin/nom.exe>

Contraintes :
- Utilise la distribution dist/nsis-linux-x64 (ou amd64 si demandé).
- Ne produis pas de MSI.
- Compile avec -WX et vérifie que le PE généré est valide.
- Ne prétends pas avoir testé l’installation réelle sous Windows.
- Rends compte des hypothèses, des commandes exécutées et des limites.
```
