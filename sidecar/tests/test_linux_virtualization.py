import tempfile
import unittest
from pathlib import Path

from macdfir_sidecar.linux_artifacts import scan_linux_root
from macdfir_sidecar.sqlite_extract import integer_ip_text


class LinuxVirtualizationTest(unittest.TestCase):
    def test_openwrt_lxc_and_pve_configs_are_extracted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            (root / "etc/config").mkdir(parents=True)
            (root / "etc/config/wireless").write_text("config wifi-device 'radio0'\n\toption channel '6'\nconfig wifi-iface\n\toption ssid 'HomeNet'\n\toption key 'secret'\n", encoding="utf-8")
            (root / "var/lib/lxc/db").mkdir(parents=True)
            (root / "var/lib/lxc/db/config").write_text("lxc.uts.name = db\nlxc.rootfs.path = /var/lib/lxc/db/rootfs\nlxc.start.auto = 1\nlxc.net.0.ipv4.address = 10.0.3.20/24\n", encoding="utf-8")
            (root / "etc/pve/qemu-server").mkdir(parents=True)
            (root / "etc/pve/qemu-server/100.conf").write_text("name: webserver\nmemory: 4096\ncores: 4\nnet0: virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0\n", encoding="utf-8")
            result = scan_linux_root(root, Path(directory) / "out")
            self.assertEqual(result["linux_openwrt"], 2)
            self.assertEqual(result["linux_virtualization"], 2)
            self.assertEqual(result["linux_containers"], 2)
            virt = (Path(directory) / "out/linux_virtualization.jsonl").read_text(encoding="utf-8")
            self.assertIn('"lxc"', virt)
            self.assertIn('"webserver"', virt)

    def test_integer_ip_conversion_uses_inet_aton_order(self):
        self.assertEqual(integer_ip_text(859467171), "51.58.109.163")
        self.assertEqual(integer_ip_text(0), "0.0.0.0")
        self.assertEqual(integer_ip_text(2**32), "")


if __name__ == "__main__":
    unittest.main()
