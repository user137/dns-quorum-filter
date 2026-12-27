# DNS Quorum Filter, server edition (T-305 batch 7a). Packs a binary built
# beforehand (the CI musl build): rpmbuild -bb --define "_version X"
# --define "_binary /path/to/dnsqb-service" --define "_srcdir packaging/linux".
Name:           dnsqb-service
Version:        %{_version}
# No %{?dist}: one static binary serves every rpm distribution, and a tag
# such as .fc45 would claim the package is for that release only.
Release:        1
Summary:        DNS Quorum Filter, server edition
License:        Apache-2.0
URL:            https://github.com/user137/dns-quorum-filter
Requires:       ca-certificates
Requires:       systemd
BuildRequires:  systemd-rpm-macros
# A static binary: nothing to find, nothing to strip.
AutoReqProv:    no
%global debug_package %{nil}
%global __strip /bin/true

%description
A local DNS-over-HTTPS and plain DNS resolver that asks several public
filtering DNS providers in parallel and blocks a name if any one of them
does. Runs as a systemd service; nothing is enabled or started on install.

%install
install -D -m 0755 %{_binary} %{buildroot}%{_bindir}/dnsqb-service
install -D -m 0644 %{_srcdir}/dnsqb-service.service %{buildroot}%{_unitdir}/dnsqb-service.service
install -D -m 0644 %{_srcdir}/resolver_config.example.toml %{buildroot}%{_docdir}/dnsqb-service/resolver_config.example.toml
install -D -m 0644 %{_srcdir}/README.md %{buildroot}%{_docdir}/dnsqb-service/README.md
install -D -m 0644 %{_srcdir}/../../LICENSE %{buildroot}%{_licensedir}/dnsqb-service/LICENSE

%post
# Applies the distribution's preset on first install (Fedora's default for
# an unknown unit: disabled); never starts it.
%systemd_post dnsqb-service.service
if [ "$1" -eq 1 ]; then
    cat <<'EOF'
dnsqb-service is installed but not started. Next:
  sudo systemctl start dnsqb-service
  sudo dnsqb-service consent grant --data-dir /var/lib/dns-quorum-filter
  sudo dnsqb-service selftest --data-dir /var/lib/dns-quorum-filter
EOF
fi

%preun
%systemd_preun dnsqb-service.service

%postun
# An upgrade restarts a running service; removal keeps /var/lib/private/dns-quorum-filter.
%systemd_postun_with_restart dnsqb-service.service

%files
%{_bindir}/dnsqb-service
%{_unitdir}/dnsqb-service.service
%doc %{_docdir}/dnsqb-service/resolver_config.example.toml
%doc %{_docdir}/dnsqb-service/README.md
%license %{_licensedir}/dnsqb-service/LICENSE
