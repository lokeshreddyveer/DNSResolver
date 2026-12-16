# Functions for the dev install flow, kept apart so they can be tested against fake apps (Packages/DNSKit/Tests/.../InstallFlowTests).
# `verify_fn` is the check a copy must pass before it is trusted; the real one is set by dev-notarized-install.sh.

verify_fn=${verify_fn:-verify_app}

# Identity of an app bundle that does not depend on the current source tree: marketing version, build, the embedded extension's build
# and the SHA-256 of the main executable. Written at stage time, compared at install time.
app_identity() {   # $1: app path
  local p="$1/Contents/Info.plist" e="$1/Contents/Library/SystemExtensions"
  local ver build ext exe
  ver=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$p" 2>/dev/null || echo "?")
  build=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$p" 2>/dev/null || echo "?")
  ext=$(for x in "$e"/*.systemextension(N); do /usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$x/Contents/Info.plist" 2>/dev/null; done | head -1)
  exe=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$p" 2>/dev/null || echo "")
  local sum="none"
  [[ -n "$exe" && -f "$1/Contents/MacOS/$exe" ]] && sum=$(shasum -a 256 "$1/Contents/MacOS/$exe" | cut -d' ' -f1)
  echo "$ver|$build|${ext:-none}|$sum"
}

# A previous install that was interrupted (a crash, a power cut, a failed copy) leaves a ".old" or ".new" copy next to the app.
# Called first, every time: a ".new" is never trusted; a ".old" goes back when the current app is missing or does not verify.
recover_stale() {   # $1: the folder that holds the app
  local root="$1" dest="$1/DNS Resolver.app" old="$1/.DNS Resolver.old.app" new="$1/.DNS Resolver.new.app"
  rm -rf "$new"
  [[ -d "$old" ]] || return 0
  if [[ -d "$dest" ]] && $verify_fn "$dest"; then
    rm -rf "$old"                                   # the install had finished; only the leftover remains
  else
    rm -rf "$dest"; mv "$old" "$dest" && echo "restored the previous app after an interrupted install"
  fi
}

# Replaces the app with a staged copy, atomically from the user's point of view, and puts the previous one back if anything fails.
swap_in() {   # $1: folder, $2: staged app, $3: rollback copy path
  local root="$1" stage="$2" rollback="$3" dest="$1/DNS Resolver.app" old="$1/.DNS Resolver.old.app" new="$1/.DNS Resolver.new.app"
  rm -rf "$new" "$old"; ditto "$stage" "$new"
  # Nothing is touched until the copy verifies; the current app is moved aside only then, and put back if anything after that fails.
  if $verify_fn "$new"; then
    local moved=0
    if [[ ! -d "$dest" ]] || { mv "$dest" "$old" && moved=1; }; then
      if mv "$new" "$dest" && $verify_fn "$dest"; then rm -rf "$old"; return 0; fi
    fi
    echo "install failed; restoring the previous app"
    rm -rf "$new"
    if (( moved )) || [[ -d "$old" ]]; then rm -rf "$dest"; mv "$old" "$dest"
    elif [[ ! -d "$dest" && -d "$rollback" ]]; then ditto "$rollback" "$dest"; fi
    return 1
  fi
  echo "the staged copy did not verify after being copied; the installed app was not touched"
  rm -rf "$new"
  return 1
}
