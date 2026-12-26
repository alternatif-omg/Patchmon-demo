"""System and package inventory collectors."""

from patchmon.collectors.docker_collector import collect_docker_images, collect_docker_inventory
from patchmon.collectors.dpkg_collector import DpkgDistroAdapter
from patchmon.collectors.kernel_reboot import collect_kernel_and_reboot
from patchmon.collectors.lang_pkg_collector import collect_language_packages
from patchmon.collectors.os_info import collect_os_info, osv_os_ecosystem
from patchmon.collectors.rpm_collector import RpmDistroAdapter
from patchmon.collectors.runtime_collector import collect_runtimes
from patchmon.collectors.service_topology import build_server_topology, discover_proxy_sites_and_paths

__all__ = [
    "DpkgDistroAdapter",
    "RpmDistroAdapter",
    "build_server_topology",
    "collect_docker_images",
    "collect_docker_inventory",
    "collect_kernel_and_reboot",
    "collect_language_packages",
    "collect_os_info",
    "collect_runtimes",
    "discover_proxy_sites_and_paths",
    "osv_os_ecosystem",
]
