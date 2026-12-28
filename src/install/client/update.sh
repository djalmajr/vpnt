# $1 SHA-256 of the package, $2 its size in bytes, $3 the signing team. Package on stdin.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
LC_ALL=C; export LC_ALL
unset TMPDIR IFS ENV BASH_ENV CDPATH
umask 077
work=$(mktemp -d /private/var/db/vpnt-update.XXXXXXXXXX) || exit 71
trap 'rm -rf "$work"' EXIT
trap 'exit 72' HUP INT TERM
copy=$work/component.pkg
head -c "$(($2 + 1))" > "$copy" || exit 73
[ "$(stat -f %z "$copy")" = "$2" ] || exit 74
[ "$(openssl dgst -sha256 -r < "$copy" | cut -c1-64)" = "$1" ] || exit 75
signature=$(pkgutil --check-signature "$copy") || exit 76
printf '%s\n' "$signature" | grep -q '^   Status: signed by a developer certificate issued by Apple for distribution$' || exit 77
printf '%s\n' "$signature" | grep -q "^    1\. Developer ID Installer: .* ($3)\$" || exit 78
installer -pkg "$copy" -target / > /dev/null 2>&1 || exit 79
