#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    printf 'Uso: sudo bash %s [--etc-dir DIRECTORIO] ARCHIVO_SALIDA\n' "${0##*/}" >&2
    printf 'El archivo de salida no debe existir. --etc-dir sirve para pruebas.\n' >&2
}

etc_dir=/etc
if [[ ${1-} == --etc-dir ]]; then
    if (( $# < 3 )); then usage; exit 2; fi
    etc_dir=$2
    shift 2
fi
if (( $# != 1 )); then usage; exit 2; fi
output=$1
if [[ ! -d $etc_dir || -L $etc_dir ]]; then
    printf 'Error: el directorio indicado no existe o es un enlace: %q\n' "$etc_dir" >&2
    exit 1
fi
if [[ $etc_dir != /* ]]; then
    printf 'Error: el directorio de configuracion debe ser una ruta absoluta.\n' >&2
    exit 1
fi
etc_dir=${etc_dir%/}
[[ -n $etc_dir ]] || etc_dir=/
if [[ $etc_dir == / ]]; then
    printf 'Error: no se permite usar / como directorio de configuracion.\n' >&2
    exit 1
fi

tmp_dir=$(mktemp -d)
cleanup() {
    rm -f -- "$tmp_dir/paths" "$tmp_dir/sorted"
    rmdir -- "$tmp_dir"
}
trap cleanup EXIT

if ! find -P "$etc_dir" -print0 > "$tmp_dir/paths"; then
    printf 'Error: no se pudo inventariar todo %q; no se ha creado el informe.\n' "$etc_dir" >&2
    exit 1
fi
LC_ALL=C sort -z "$tmp_dir/paths" > "$tmp_dir/sorted"

set -o noclobber
if ! { exec 3> "$output"; } 2>/dev/null; then
    printf 'Error: no se puede crear el informe o ya existe: %q\n' "$output" >&2
    exit 1
fi
set +o noclobber

report_failed() {
    printf 'Error: recopilacion incompleta; revise o elimine el informe parcial %q.\n' "$output" >&2
}
trap 'report_failed; cleanup' EXIT

{
    printf 'INFORME SELECTIVO DE CONFIGURACION - VERSION 1\n'
    printf 'Identificador (nombre original del informe): %q\n' "${output##*/}"
    printf 'No es una copia completa ni un diff completo de /etc.\n'
    printf 'No se incluyen contenidos arbitrarios, secretos ni hashes de archivos.\n'
    printf 'Rutas, propietarios y opciones pueden contener datos internos: revise antes de compartir.\n'
    printf 'Los enlaces simbolicos no se siguen. Los valores no reconocidos se omiten.\n'
    printf 'Los controles PAM complejos, argumentos no permitidos y reglas sudo se omiten.\n'
    printf 'Las secciones de dominio SSSD se numeran y no incluyen su nombre.\n'
    printf '\n== INVENTARIO: tipo permisos UID GID ruta ==\n'
} >&3

while IFS= read -r -d '' path; do
    relative=${path#"$etc_dir"}
    [[ -n $relative ]] || relative=/
    if ! metadata=$(stat --printf='%F %a %u %g' -- "$path"); then
        printf 'Error: no se puede inspeccionar %q.\n' "$path" >&2
        exit 1
    fi
    printf '%s %q\n' "$metadata" "$relative" >&3
done < "$tmp_dir/sorted"

printf '\n== OPCIONES SELECCIONADAS ==\n' >&3
while IFS= read -r -d '' path; do
    relative=${path#"$etc_dir"}
    [[ -f $path && ! -L $path ]] || continue
    kind=
    case $relative in
        /nsswitch.conf) kind=nss ;;
        /pam.d/*) if [[ $relative != /pam.d/*/* ]]; then kind=pam; fi ;;
        /sudoers|/sudoers.d/*) if [[ $relative != /sudoers.d/*/* ]]; then kind=sudo; fi ;;
        /sssd/sssd.conf|/sssd/conf.d/*.conf) if [[ $relative != /sssd/conf.d/*/* ]]; then kind=sssd; fi ;;
        /ldap.conf|/ldap/ldap.conf|/openldap/ldap.conf) kind=ldap ;;
        /login.defs) kind=login ;;
        /security/faillock.conf) kind=faillock ;;
    esac
    [[ -n $kind ]] || continue
    printf '\n-- %q --\n' "$relative" >&3
    if ! LC_ALL=C awk -v kind="$kind" '
        function trim(s) {
            sub(/^[[:space:]]+/, "", s)
            sub(/[[:space:]]+$/, "", s)
            return s
        }
        function boolean(s) {
            return s ~ /^(true|false|yes|no|0|1)$/
        }
        function pamflag(s) {
            return s ~ /^(forward_pass|use_first_pass|try_first_pass|use_authtok|ignore_unknown_user|ignore_authinfo_unavail|local_users_only|nullok|no_pass_expiry|quiet|silent|even_deny_root|audit)$/
        }
        function nssservice(s) {
            return s ~ /^(files|systemd|sss|ldap|compat|dns|resolve|myhostname|mymachines|nis|nisplus|winbind|db|altfiles|mdns|mdns4|mdns6|mdns_minimal|mdns4_minimal|mdns6_minimal)$/
        }
        function nssaction(s) {
            return s ~ /^\[!?(success|notfound|unavail|tryagain)=(return|continue|merge)\]$/
        }
        BEGIN { section = ""; domains = 0 }
        {
            line = $0
            sub(/[[:space:]]*#.*/, "", line)
            line = trim(line)
            if (line == "") next
            low = tolower(line)

            if (kind == "pam") {
                n = split(low, a, /[[:space:]]+/)
                type = a[1]
                if (type !~ /^-?(auth|account|password|session)$/ || n < 3) next
                i = 2
                control = a[i]
                if (control ~ /^\[/) {
                    while (i <= n && a[i] !~ /\]$/) i++
                    if (i > n) next
                    control = "<complex-omitted>"
                } else if (control !~ /^(required|requisite|sufficient|optional|include|substack)$/) next
                i++
                module = a[i]
                sub(/^.*\//, "", module)
                if (module !~ /^pam_[a-z0-9_]+\.so$/) next
                result = type " " control " " module
                for (i++; i <= n; i++) if (pamflag(a[i])) result = result " " a[i]
                print result
                next
            }
            if (kind == "nss") {
                if (low !~ /^(passwd|group|shadow|sudoers|netgroup|automount|hosts):/) next
                split(low, parts, ":")
                n = split(trim(parts[2]), a, /[[:space:]]+/)
                result = parts[1] ":"
                for (i = 1; i <= n; i++) {
                    if (nssservice(a[i]) || nssaction(a[i])) result = result " " a[i]
                    else if (a[i] != "") result = result " <omitted>"
                }
                print result
                next
            }
            if (kind == "sudo") {
                if (low !~ /^defaults[[:space:]]+/) next
                sub(/^defaults[[:space:]]+/, "", low)
                n = split(low, a, /,/)
                for (i = 1; i <= n; i++) {
                    option = trim(a[i])
                    if (option ~ /^!?(authenticate|env_reset|use_pty|requiretty|rootpw|targetpw|runaspw|env_editor|visiblepw|pwfeedback|noexec|set_home|always_set_home|log_input|log_output)$/)
                        print "defaults " option
                }
                next
            }
            if (kind == "sssd" && low ~ /^\[/) {
                if (low ~ /^\[domain\/[^]]+\]$/) {
                    domains++
                    section = "domain-" domains
                } else if (low ~ /^\[(sssd|nss|pam|sudo|autofs|ssh|ifp)\]$/) {
                    section = substr(low, 2, length(low) - 2)
                } else section = ""
                if (section != "") print "[" section "]"
                next
            }
            if (kind == "sssd" || kind == "faillock") {
                pos = index(low, "=")
                if (pos == 0) {
                    key = trim(low)
                    value = "true"
                } else {
                    key = trim(substr(low, 1, pos - 1))
                    value = trim(substr(low, pos + 1))
                }
                if (kind == "sssd") {
                    if (section == "") next
                    if (key ~ /^(id_provider|auth_provider|access_provider|chpass_provider|sudo_provider)$/ &&
                        value ~ /^(ldap|ad|ipa|krb5|proxy|files|simple|permit|deny|none)$/)
                        print key " = " value
                    else if (key ~ /^(enumerate|cache_credentials|use_fully_qualified_names|ldap_id_use_start_tls|ldap_tls_reqcert_allow_missing|ignore_group_members|offline_credentials_expiration)$/ &&
                        (boolean(value) || (key == "offline_credentials_expiration" && value ~ /^[0-9]+$/)))
                        print key " = " value
                    else if (key == "ldap_tls_reqcert" && value ~ /^(never|allow|try|demand|hard)$/)
                        print key " = " value
                } else {
                    if (key ~ /^(deny|unlock_time|fail_interval|root_unlock_time)$/ && value ~ /^[0-9]+$/)
                        print key " = " value
                    else if (key ~ /^(audit|silent|no_log_info|even_deny_root|local_users_only)$/ && boolean(value))
                        print key " = " value
                }
                next
            }
            n = split(low, a, /[[:space:]=]+/)
            if (n < 2) next
            if (kind == "ldap" && a[1] ~ /^(tls_reqcert|ssl|pam_password)$/ &&
                a[2] ~ /^(never|allow|try|demand|hard|on|off|start_tls|clear|crypt|md5|exop)$/)
                print a[1] " = " a[2]
            if (kind == "login" && a[1] ~ /^(pass_max_days|pass_min_days|pass_warn_age|uid_min|uid_max|gid_min|gid_max|sys_uid_min|sys_uid_max|sys_gid_min|sys_gid_max|umask)$/ && a[2] ~ /^[0-9]+$/)
                print a[1] " = " a[2]
        }
    ' "$path" >&3; then
        printf 'Error: no se puede leer o procesar %q.\n' "$path" >&2
        exit 1
    fi
done < "$tmp_dir/sorted"

printf '\n== FIN DEL INFORME ==\n' >&3
exec 3>&-
trap cleanup EXIT
printf 'Informe creado: %s\nRevise su contenido antes de compartirlo.\n' "$output"
