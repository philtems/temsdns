# Usage (bash/zsh): source /chemin/vers/nsis-linux-x64/activate.sh
_nsis_activate_self="${BASH_SOURCE:-$0}"
NSIS_HOME="$(CDPATH= cd -- "$(dirname -- "$_nsis_activate_self")" && pwd)"
export NSIS_HOME
case ":$PATH:" in
	*":$NSIS_HOME/bin:"*) ;;
	*) PATH="$NSIS_HOME/bin:$PATH"; export PATH ;;
esac
unset _nsis_activate_self
