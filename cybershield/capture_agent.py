"""Opt-in, IPv4 own-interface capture on local Windows only. No packet persistence."""
from __future__ import annotations
import ctypes
import ipaddress
import os
import sys
import threading
import time
from dataclasses import dataclass
from cybershield.flows import FlowAccumulator, MAX_PACKETS, CaptureError

DURATIONS = (15, 30, 60)
RESULT_TTL_SECONDS = 900


@dataclass(frozen=True)
class Interface:
    name: str
    address: str


def available_interfaces():
    if sys.platform != "win32":
        return [], "Local capture is currently supported only on Windows."
    try:
        # Check for the approved Npcap library before importing Scapy. No installation.
        ctypes.WinDLL(os.path.join(os.environ["SystemRoot"], "System32", "Npcap", "wpcap.dll"))
    except (OSError, KeyError):
        return [], "Npcap is not installed. Install it from npcap.com separately."
    try:
        from scapy.all import conf
        if not conf.use_pcap:
            return [], "Npcap is unavailable or not accessible to this user."
        adapters = []
        for iface in conf.ifaces.values():
            address = getattr(iface, "ip", None)
            name = getattr(iface, "network_name", None)
            if not address or not name:
                continue
            try:
                ip = ipaddress.IPv4Address(address)
                if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:
                    continue
            except ipaddress.AddressValueError:
                continue
            adapters.append(Interface(str(name), str(ip)))
        return adapters, None if adapters else "No eligible IPv4 interface found."
    except Exception:
        return [], "Capture driver or interface is unavailable."


def scapy_backend(iface, stop, seconds, observe):
    """Only local assigned IPv4 traffic; never promiscuous, never stores packets."""
    from scapy.all import AsyncSniffer, Ether, IP
    started = threading.Event()
    def on_packet(packet):
        if IP not in packet:
            return
        ip = packet[IP]
        if iface.address not in (ip.src, ip.dst):
            return
        # Convert a transient packet only to extract header/length metadata.
        # No payload is retained, written, printed, or transmitted.
        linktype = 1 if Ether in packet else 101
        observe(float(packet.time), bytes(packet if linktype == 1 else ip), linktype)
    sniffer = AsyncSniffer(iface=iface.name, filter=f"ip and host {iface.address}",
                           promisc=False, store=False,
                           prn=on_packet, started_callback=started.set)
    try:
        sniffer.start()
        if not started.wait(5):
            raise RuntimeError("Capture could not start")
        deadline = time.monotonic() + seconds
        while sniffer.running and not stop.wait(.1) and time.monotonic() < deadline:
            pass
    finally:
        if sniffer.running:
            sniffer.stop(join=True)
        else:
            sniffer.join()


class CaptureManager:
    """One local operator session; bounded, stoppable, ephemeral memory only."""
    def __init__(self, backend=scapy_backend, interface_provider=available_interfaces):
        self.backend = backend
        self.interface_provider = interface_provider
        self.lock = threading.RLock()
        self.owner = None
        self.stop_event = None
        self.accumulator = None
        self.phase = "idle"
        self.started = self.finished = 0.0
        self.seconds = 0
        self.message = ""

    def start(self, owner, interface_name, seconds, consent):
        if not consent or seconds not in DURATIONS or not owner:
            raise ValueError("Choose a duration and confirm capture permission.")
        adapters, error = self.interface_provider()
        iface = next((i for i in adapters if i.name == interface_name), None)
        if iface is None:
            raise ValueError(error or "Choose an available local interface.")
        with self.lock:
            if self.phase == "running":
                raise ValueError("A capture is already running.")
            self.owner = owner
            self.phase = "running"
            self.started = time.monotonic()
            self.finished = 0.0
            self.seconds = seconds
            self.message = ""
            self.stop_event = threading.Event()
            self.accumulator = FlowAccumulator()
            stop = self.stop_event
        threading.Thread(target=self._run, args=(iface, stop, seconds), daemon=True).start()

    def _run(self, iface, stop, seconds):
        def observe(ts, packet, linktype):
            with self.lock:
                if stop.is_set():
                    return
                if self.accumulator.total >= MAX_PACKETS:
                    stop.set()
                    self.message = "Packet limit reached."
                    return
                try:
                    self.accumulator.observe(ts, packet, linktype)
                except CaptureError:
                    self.message = "Flow limit reached."
                    stop.set()
        phase = "complete"
        try:
            self.backend(iface, stop, seconds, observe)
        except Exception:
            phase = "error"
        finally:
            with self.lock:
                self.phase = phase
                if phase == "error":
                    self.message = "Capture could not complete. Check Npcap installation, adapter and permissions."
                self.finished = time.monotonic()
                stop.set()

    def stop(self, owner):
        with self.lock:
            if self.owner != owner or self.phase != "running":
                return False
            self.stop_event.set()
            self.message = "Stopped by user."
            return True

    def snapshot(self, owner):
        with self.lock:
            if self.owner != owner or self.accumulator is None:
                return {"phase":"idle"}
            if self.phase != "running" and time.monotonic() - self.finished > RESULT_TTL_SECONDS:
                self.accumulator = None
                self.owner = None
                self.phase = "idle"
                return {"phase":"idle"}
            result = self.accumulator.result()
            result["flows"] = result["flows"][:250]
            elapsed = (time.monotonic() if self.phase=="running" else self.finished)-self.started
            return {"phase":self.phase, "duration": self.seconds, "elapsed":max(0,min(self.seconds,elapsed)),
                    "message":self.message, "result":result}