# watchtower: static IP with NetworkManager (Kali)

Kali uses NetworkManager, not netplan. Connection name `Wired connection 1`, interface `eth0`, Internal Network `DNS-LAB`.

Guest `watchtower`:

```bash
sudo nmcli connection modify "Wired connection 1" \
  ipv4.method manual \
  ipv4.addresses 10.20.30.30/24 \
  ipv4.gateway "" \
  ipv4.dns ""
sudo nmcli connection down "Wired connection 1"
sudo nmcli connection up "Wired connection 1"
ip addr
ip route
```

Verified result: `eth0` has `10.20.30.30/24`, and the only route is `10.20.30.0/24 dev eth0`.

Host (Windows PowerShell), VM powered off, to set the capture adapter:

```powershell
.\VBoxManage.exe modifyvm "watchtower" --nic1 intnet --intnet1 DNS-LAB --nicpromisc1 allow-all
.\VBoxManage.exe showvminfo "watchtower" | Select-String "NIC"
```

Verified result: NIC 1 on Internal Network `DNS-LAB`, `Promisc Policy: allow-all`, NICs 2 to 8 disabled.

See `experiments/01-lab-network.md` for the full evidence.
