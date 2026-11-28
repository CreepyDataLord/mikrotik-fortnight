# Router-side setup

Run these in WinBox, New Terminal. Replace the addresses with your own tunnel values.

## 1. A dedicated API user

```routeros
/user group add name=th-api policy=read,write,policy,test,password,sensitive,sniff,romon,api
/user add name=tabularhost group=th-api password="CHANGE-ME" address=10.250.0.1
```

The `address` limit means this user can only log in from the portal's tunnel address. The console creates temporary scripts with the policies listed above, so a group with fewer policies will make setup and multi-line scripts fail.

## 2. Open the API to the tunnel only

```routeros
/ip service set api disabled=no port=8728 address=10.250.0.0/24
/ip firewall filter add chain=input in-interface=wg-mgmt protocol=tcp dst-port=8728 src-address=10.250.0.1 action=accept place-before=0 comment="TabularHost API via WireGuard"
```

Do not allow the API from the internet. The client speaks the plain API, which is not encrypted.

## 3. Handshake checks on the web server

The connection check reads WireGuard handshakes with sudo. Add this with `visudo -f /etc/sudoers.d/tabularhost`, using your web server's user:

```
www-data ALL=(root) NOPASSWD: /usr/bin/wg show all latest-handshakes
```

## 4. SELinux (RHEL, Rocky, Alma)

If the portal reports `errno 13` or permission denied when opening the connection:

```bash
setsebool -P httpd_can_network_connect 1
```

Then restart PHP-FPM.

## Common errors

| Message | Meaning |
| --- | --- |
| `errno 110` | Packets are dropped. Check the tunnel handshake, then the input firewall rule. |
| `errno 111` | The router answered but nothing listens on that port. Enable the API service. |
| `Login failed` | Wrong username or password. |
| `did not answer` | The router is overloaded. Wait and retry. |
