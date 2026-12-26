NSIS pour Linux x86_64 (binaire hôte natif 64 bits)
====================================================

Ce répertoire est une distribution autonome de NSIS. Le lanceur bin/makensis
est un script relocalisable: il positionne NSISDIR et NSISCONFDIR puis exécute
libexec/makensis (ELF x86_64 natif). Les installeurs produits sont des
exécutables Windows PE (architecture cible par défaut: x86).

Utilisation directe:
  ./bin/makensis -VERSION
  ./bin/makensis /chemin/vers/mon_script.nsi

Ou via le PATH (bash/zsh):
  source ./activate.sh
  makensis /chemin/vers/mon_script.nsi

Pour produire des installeurs Windows 64 bits :
  reconstruire avec: Scripts/build-linux.sh --arch amd64
  puis utiliser la distribution dist/nsis-linux-x64-amd64/ (sa cible par
  défaut est déjà amd64-unicode).

Documentation complète:
  share/doc/nsis/linux-packaging/README.md
  share/doc/nsis/linux-packaging/AI-INSTALLER-GUIDE.md
  share/doc/nsis/linux-packaging/templates/

Données embarquées (includes, stubs, plugins): share/nsis/
Configuration: etc/nsisconf.nsh
Documentation NSIS d'origine: share/doc/nsis/Docs/

Paquet Debian/Ubuntu/Mint:
  Scripts/build-linux-deb.sh produit dist/nsis-linux-x64_*_amd64.deb.
  Voir linux-packaging/README.md (section 5) avant de le diffuser.
