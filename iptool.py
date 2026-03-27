#!/usr/bin/env python3
"""
IP Intelligence Tool - Professional CLI
Companion to the IP Intelligence web app.

Usage:
  python iptool.py analyze 8.8.8.8
  python iptool.py analyze 192.168.1.0/24 --no-osint
  python iptool.py compare 8.8.8.8 1.1.1.1
  python iptool.py subnet 192.168.1.0/24 --count 4
  python iptool.py subnet 192.168.1.0/24 --hosts 50
  python iptool.py vlsm 10.0.0.0/24 --hosts 50 25 10 6 2
  python iptool.py range 10.0.0.1 10.0.0.20
  python iptool.py supernet 192.168.0.0/24 192.168.1.0/24 192.168.2.0/24
  python iptool.py bulk ips.txt
  python iptool.py bulk ips.txt --export json --output results.json
"""

import ipaddress
import json
import sys
import math
import csv
import re
import os
from typing import Optional, List, Tuple, Dict, Any
from io import StringIO

import click

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    from rich.padding import Padding
    from rich.rule import Rule
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.columns import Columns
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    click.echo("Install rich for beautiful output: pip install rich", err=True)
    sys.exit(1)

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

console = Console()

VERSION = "1.0.0"

# ─── CONSTANTS ────────────────────────────────────────────────────────────────

BOGON_RANGES = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
]

SPECIAL_RANGES = [
    ("127.0.0.0/8",       "Loopback",               "Points back to the local machine"),
    ("169.254.0.0/16",    "Link-Local (APIPA)",      "Auto-assigned when DHCP fails"),
    ("224.0.0.0/4",       "Multicast",               "One-to-many group communication"),
    ("255.255.255.255/32","Limited Broadcast",        "Broadcast to all hosts on local network"),
    ("0.0.0.0/8",         "Unspecified",              "This network — used before host knows its IP"),
    ("100.64.0.0/10",     "Shared / CGN",             "Carrier-Grade NAT (RFC 6598)"),
    ("192.0.2.0/24",      "Documentation (TEST-NET-1)","Reserved for examples only"),
    ("198.51.100.0/24",   "Documentation (TEST-NET-2)","Reserved for examples only"),
    ("203.0.113.0/24",    "Documentation (TEST-NET-3)","Reserved for examples only"),
    ("198.18.0.0/15",     "Benchmarking",             "Network device benchmarking (RFC 2544)"),
    ("240.0.0.0/4",       "Reserved",                 "Reserved for future use"),
    ("10.0.0.0/8",        "RFC 1918 Private",         "Class A private address space"),
    ("172.16.0.0/12",     "RFC 1918 Private",         "Class B private address space"),
    ("192.168.0.0/16",    "RFC 1918 Private",         "Class C private address space"),
]

# ─── CORE IP LOGIC ────────────────────────────────────────────────────────────

def parse_ip(value: str) -> Tuple[ipaddress.IPv4Address, Optional[int]]:
    """Parse IP with optional CIDR prefix. Returns (ip, prefix or None)."""
    value = value.strip()
    if "/" in value:
        parts = value.split("/", 1)
        ip = ipaddress.IPv4Address(parts[0])
        prefix = int(parts[1])
        if not 0 <= prefix <= 32:
            raise ValueError(f"Prefix /{prefix} out of range 0-32")
        return ip, prefix
    return ipaddress.IPv4Address(value), None


def get_class(ip: ipaddress.IPv4Address) -> Dict[str, Any]:
    first = int(ip) >> 24
    if first <= 127:
        return {"class": "A", "range": "0–127", "purpose": "Large networks",
                "mask": "255.0.0.0", "prefix": 8}
    if first <= 191:
        return {"class": "B", "range": "128–191", "purpose": "Medium networks",
                "mask": "255.255.0.0", "prefix": 16}
    if first <= 223:
        return {"class": "C", "range": "192–223", "purpose": "Small networks",
                "mask": "255.255.255.0", "prefix": 24}
    if first <= 239:
        return {"class": "D", "range": "224–239", "purpose": "Multicast",
                "mask": None, "prefix": None}
    return {"class": "E", "range": "240–255", "purpose": "Experimental/Reserved",
            "mask": None, "prefix": None}


def get_scope(ip: ipaddress.IPv4Address) -> Dict[str, str]:
    private_ranges = [
        (ipaddress.IPv4Network("10.0.0.0/8"),     "Class A Private (10.0.0.0/8)",    "RFC 1918"),
        (ipaddress.IPv4Network("172.16.0.0/12"),  "Class B Private (172.16.0.0/12)", "RFC 1918"),
        (ipaddress.IPv4Network("192.168.0.0/16"), "Class C Private (192.168.0.0/16)","RFC 1918"),
    ]
    special_ranges = [
        (ipaddress.IPv4Network("127.0.0.0/8"),    "Loopback",               "RFC 5735"),
        (ipaddress.IPv4Network("169.254.0.0/16"), "Link-Local (APIPA)",     "RFC 3927"),
        (ipaddress.IPv4Network("224.0.0.0/4"),    "Multicast",              "RFC 5771"),
        (ipaddress.IPv4Network("240.0.0.0/4"),    "Reserved/Experimental",  "RFC 5735"),
        (ipaddress.IPv4Network("0.0.0.0/8"),      "This Network",           "RFC 5735"),
        (ipaddress.IPv4Network("100.64.0.0/10"),  "Shared Address (CGN)",   "RFC 6598"),
        (ipaddress.IPv4Network("192.0.2.0/24"),   "Documentation TEST-NET-1","RFC 5737"),
        (ipaddress.IPv4Network("198.51.100.0/24"),"Documentation TEST-NET-2","RFC 5737"),
        (ipaddress.IPv4Network("203.0.113.0/24"), "Documentation TEST-NET-3","RFC 5737"),
        (ipaddress.IPv4Network("198.18.0.0/15"),  "Benchmarking",           "RFC 2544"),
        (ipaddress.IPv4Network("255.255.255.255/32"),"Limited Broadcast",   "RFC 5735"),
    ]
    for net, label, rfc in private_ranges:
        if ip in net:
            return {"type": "PRIVATE", "label": label, "rfc": rfc,
                    "desc": "Not routable on the public internet."}
    for net, label, rfc in special_ranges:
        if ip in net:
            return {"type": "SPECIAL", "label": label, "rfc": rfc,
                    "desc": f"Special-use address: {label}"}
    return {"type": "PUBLIC", "label": "Public IP", "rfc": "",
            "desc": "Globally routable on the internet."}


def get_special_flags(ip: ipaddress.IPv4Address) -> List[Dict[str, str]]:
    flags = []
    for cidr, name, desc in SPECIAL_RANGES:
        try:
            if ip in ipaddress.IPv4Network(cidr, strict=False):
                flags.append({"name": name, "range": cidr, "desc": desc})
        except Exception:
            pass
    return flags


def is_bogon(ip: ipaddress.IPv4Address) -> bool:
    for cidr in BOGON_RANGES:
        try:
            if ip in ipaddress.IPv4Network(cidr, strict=False):
                return True
        except Exception:
            pass
    return False


def get_network_info(ip: ipaddress.IPv4Address, prefix: int) -> Dict[str, Any]:
    net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    total = net.num_addresses
    if prefix == 32:
        usable, first, last = 1, str(net.network_address), str(net.network_address)
    elif prefix == 31:
        usable = 2
        hosts = list(net.hosts()) or [net.network_address, net.broadcast_address]
        first = str(hosts[0])
        last  = str(hosts[-1])
    else:
        usable = max(0, total - 2)
        first = str(net.network_address + 1)
        last  = str(net.broadcast_address - 1)

    return {
        "network":    str(net.network_address),
        "broadcast":  str(net.broadcast_address),
        "mask":       str(net.netmask),
        "wildcard":   str(net.hostmask),
        "prefix":     prefix,
        "total":      total,
        "usable":     usable,
        "first_host": first,
        "last_host":  last,
        "host_bits_set": str(net.network_address) != str(ip),
    }


def get_binary_info(ip: ipaddress.IPv4Address) -> Dict[str, Any]:
    octets = [int(x) for x in str(ip).split(".")]
    binary_octets = [format(o, "08b") for o in octets]
    full_binary = "".join(binary_octets)
    hex_str = "0x" + "".join(format(o, "02X") for o in octets)
    return {
        "dotted":   ".".join(binary_octets),
        "full":     full_binary,
        "hex":      hex_str,
        "decimal":  int(ip),
        "octets":   [{"decimal": o, "binary": b, "hex": format(o, "02X")}
                     for o, b in zip(octets, binary_octets)],
    }


def full_analyze(raw: str, prefix_override: Optional[int] = None) -> Dict[str, Any]:
    """Run complete analysis on an IP string."""
    try:
        ip, prefix = parse_ip(raw)
    except Exception as e:
        return {"input": raw, "valid": False, "error": str(e)}

    cls    = get_class(ip)
    scope  = get_scope(ip)
    flags  = get_special_flags(ip)
    bogon  = is_bogon(ip)
    binary = get_binary_info(ip)

    effective_prefix = prefix_override or prefix or cls["prefix"] or 24
    network = get_network_info(ip, effective_prefix)

    return {
        "input":   raw,
        "valid":   True,
        "ip":      str(ip),
        "prefix":  effective_prefix,
        "class":   cls,
        "scope":   scope,
        "network": network,
        "binary":  binary,
        "flags":   flags,
        "bogon":   bogon,
    }


# ─── OSINT ────────────────────────────────────────────────────────────────────

def fetch_geo(ip: str) -> Optional[Dict]:
    if not HAS_REQUESTS:
        return None
    try:
        r = requests.get(
            f"https://free.freeipapi.com/api/json/{ip}",
            timeout=8,
        )
        data = r.json()
        if data.get("ipAddress"):
            return data
        return {"error": "Lookup failed"}
    except requests.Timeout:
        return {"error": "Lookup timed out"}
    except Exception as e:
        return {"error": str(e)}


def fetch_rdns(ip: str) -> Optional[str]:
    if not HAS_REQUESTS:
        return None
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        r = requests.get(
            f"https://cloudflare-dns.com/dns-query",
            params={"name": f"{reversed_ip}.in-addr.arpa", "type": "PTR"},
            headers={"Accept": "application/dns-json"},
            timeout=5,
        )
        data = r.json()
        if data.get("Answer"):
            return data["Answer"][0]["data"].rstrip(".")
        return None
    except Exception:
        return None


def fetch_whois(ip: str) -> Optional[Dict]:
    if not HAS_REQUESTS:
        return None
    endpoints = [
        f"https://rdap.arin.net/registry/ip/{ip}",
        f"https://rdap.db.ripe.net/ip/{ip}",
        f"https://rdap.apnic.net/ip/{ip}",
    ]
    for url in endpoints:
        try:
            r = requests.get(url, timeout=6)
            if r.ok:
                data = r.json()
                parsed = {
                    "name":    data.get("name") or data.get("handle", ""),
                    "country": data.get("country", ""),
                    "start":   data.get("startAddress", ""),
                    "end":     data.get("endAddress", ""),
                }
                if data.get("events"):
                    for ev in data["events"]:
                        if ev.get("eventAction") == "registration":
                            parsed["registered"] = ev["eventDate"][:10]
                        if ev.get("eventAction") == "last changed":
                            parsed["updated"] = ev["eventDate"][:10]
                for ent in (data.get("entities") or []):
                    roles = ent.get("roles", [])
                    vcard = ent.get("vcardArray", [None, []])[1]
                    if "registrant" in roles or "abuse" in roles:
                        for v in vcard:
                            if v[0] == "fn" and not parsed.get("org"):
                                parsed["org"] = v[3]
                            if v[0] == "email" and "abuse" in roles:
                                parsed["abuse"] = v[3]
                return parsed
        except Exception:
            continue
    return None


# ─── RICH DISPLAY HELPERS ─────────────────────────────────────────────────────

SCOPE_COLORS = {"PUBLIC": "green", "PRIVATE": "yellow", "SPECIAL": "blue"}
CLASS_COLORS  = {"A": "cyan", "B": "magenta", "C": "green", "D": "yellow", "E": "red"}

def badge(text: str, color: str) -> Text:
    t = Text()
    t.append(f" {text} ", style=f"bold {color} on {color}4")
    return t


def scope_badge(scope_type: str) -> str:
    colors = {"PUBLIC": "[green]", "PRIVATE": "[yellow]", "SPECIAL": "[blue]"}
    c = colors.get(scope_type, "")
    return f"{c}[bold]{scope_type}[/bold][/]"


def bogon_badge(is_b: bool) -> str:
    if is_b:
        return "[bold red] BOGON [/bold red]"
    return "[bold green] CLEAN [/bold green]"


def print_banner():
    console.print()
    console.print(Panel.fit(
        "[bold cyan]IP Intelligence Tool[/bold cyan] [dim]v{v}[/dim]".format(v=VERSION),
        border_style="cyan",
        padding=(0, 4),
    ))
    console.print()


def display_core(result: Dict):
    cls   = result["class"]
    scope = result["scope"]
    net   = result["network"]

    t = Table(box=box.ROUNDED, show_header=False, border_style="cyan",
              padding=(0, 1), expand=False)
    t.add_column("Field", style="dim", width=20)
    t.add_column("Value")

    t.add_row("IP Address",
              f"[bold white]{result['ip']}[/bold white]  [bold green]✓ VALID[/bold green]")
    t.add_row("Class",
              f"[bold {CLASS_COLORS.get(cls['class'], 'white')}]"
              f"{cls['class']}[/]  [dim]{cls['range']} — {cls['purpose']}[/dim]")
    t.add_row("Scope",
              f"{scope_badge(scope['type'])}  [dim]{scope.get('label','')}[/dim]"
              + (f"  [dim]{scope.get('rfc','')}[/dim]" if scope.get("rfc") else ""))
    t.add_row("Description", f"[dim]{scope['desc']}[/dim]")
    if cls.get("mask"):
        t.add_row("Default Mask",
                  f"[cyan]{cls['mask']}[/cyan]  [dim](/{cls['prefix']})[/dim]")
    else:
        t.add_row("Default Mask", "[dim]N/A[/dim]")
    t.add_row("Bogon", bogon_badge(result["bogon"]))
    if net.get("host_bits_set"):
        t.add_row("[yellow]Warning[/yellow]",
                  f"[yellow]Host bits set — network address is {net['network']}[/yellow]")

    console.print(Panel(t, title="[bold]Core Identification[/bold]",
                        border_style="cyan", padding=(0, 1)))


def display_network(result: Dict):
    net = result["network"]
    t = Table(box=box.ROUNDED, show_header=False, border_style="blue",
              padding=(0, 1), expand=False)
    t.add_column("Field", style="dim", width=20)
    t.add_column("Value")

    t.add_row("CIDR Notation",    f"[bold cyan]{result['ip']}/{net['prefix']}[/bold cyan]")
    t.add_row("Network Address",  f"[white]{net['network']}[/white]")
    t.add_row("Broadcast Address",f"[white]{net['broadcast']}[/white]")
    t.add_row("First Host",       f"[green]{net['first_host']}[/green]")
    t.add_row("Last Host",        f"[green]{net['last_host']}[/green]")
    t.add_row("Subnet Mask",      f"[cyan]{net['mask']}[/cyan]")
    t.add_row("Wildcard Mask",    f"[dim]{net['wildcard']}[/dim]")
    t.add_row("Total IPs",        f"[white]{net['total']:,}[/white]")
    t.add_row("Usable Hosts",     f"[bold green]{net['usable']:,}[/bold green]")
    if net["prefix"] == 32:
        t.add_row("[dim]Note[/dim]", "[dim]Host route — single device[/dim]")
    elif net["prefix"] == 31:
        t.add_row("[dim]Note[/dim]", "[dim]Point-to-point link (RFC 3021)[/dim]")

    console.print(Panel(t, title="[bold]Network Mathematics[/bold]",
                        border_style="blue", padding=(0, 1)))


def display_binary(result: Dict):
    binary = result["binary"]
    octets = binary["octets"]

    # Build visual bit display
    bits_display = Text()
    for i, oct_info in enumerate(octets):
        for bit in oct_info["binary"]:
            if bit == "1":
                bits_display.append(f"█", style="bold cyan")
            else:
                bits_display.append(f"░", style="dim")
        if i < 3:
            bits_display.append(".", style="bold white")

    t = Table(box=box.ROUNDED, show_header=False, border_style="magenta",
              padding=(0, 1), expand=False)
    t.add_column("Field", style="dim", width=20)
    t.add_column("Value", overflow="fold")

    t.add_row("Visual",    bits_display)
    t.add_row("Dotted Bin",[f"[cyan]{binary['dotted']}[/cyan]"][0])
    t.add_row("Full 32-bit",f"[dim]{binary['full']}[/dim]")
    t.add_row("Hexadecimal",f"[bold yellow]{binary['hex']}[/bold yellow]")
    t.add_row("Decimal Int",f"[white]{binary['decimal']:,}[/white]")

    oct_table = Table(box=box.SIMPLE, show_header=True, header_style="dim")
    oct_table.add_column("Octet", justify="center")
    oct_table.add_column("Decimal", justify="center")
    oct_table.add_column("Binary", justify="center")
    oct_table.add_column("Hex", justify="center")
    for i, o in enumerate(octets):
        oct_table.add_row(
            f"[dim]{i+1}[/dim]",
            str(o["decimal"]),
            f"[cyan]{''.join(['[bold cyan]█[/]' if b=='1' else '[dim]░[/]' for b in o['binary']])}[/cyan]",
            f"[yellow]{o['hex']}[/yellow]",
        )

    console.print(Panel(t, title="[bold]Binary / Hex Conversion[/bold]",
                        border_style="magenta", padding=(0, 1)))
    console.print(Panel(oct_table, title="[bold]Octet Breakdown[/bold]",
                        border_style="magenta", padding=(0, 1)))


def display_flags(result: Dict):
    flags = result["flags"]
    if not flags:
        console.print(Panel(
            "[green]✓ No special flags detected[/green]",
            title="[bold]Special Flags[/bold]", border_style="green", padding=(0, 1)
        ))
        return

    t = Table(box=box.ROUNDED, show_header=True, border_style="yellow",
              padding=(0, 1))
    t.add_column("Flag", style="bold yellow")
    t.add_column("Range", style="dim cyan")
    t.add_column("Description", style="dim")
    for f in flags:
        t.add_row(f["name"], f["range"], f["desc"])

    console.print(Panel(t, title="[bold]Special Flags[/bold]",
                        border_style="yellow", padding=(0, 1)))


def display_osint(ip: str, is_public: bool):
    if not is_public:
        console.print(Panel(
            "[yellow]Geolocation and WHOIS not available for private/special IPs.\n"
            "Attempting reverse DNS only...[/yellow]",
            title="[bold]IP Intelligence[/bold]", border_style="yellow", padding=(0, 1)
        ))

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  transient=True, console=console) as prog:

        geo_data, rdns, whois_data = None, None, None

        if is_public:
            task = prog.add_task("Fetching geolocation...", total=None)
            geo_data = fetch_geo(ip)
            prog.remove_task(task)

        task = prog.add_task("Looking up reverse DNS...", total=None)
        rdns = fetch_rdns(ip)
        prog.remove_task(task)

        if is_public:
            task = prog.add_task("Fetching WHOIS/RDAP...", total=None)
            whois_data = fetch_whois(ip)
            prog.remove_task(task)

    t = Table(box=box.ROUNDED, show_header=False, border_style="green",
              padding=(0, 1), expand=False)
    t.add_column("Field", style="dim", width=22)
    t.add_column("Value")

    t.add_row("Reverse DNS",
              f"[bold cyan]{rdns}[/bold cyan]" if rdns else "[dim]No PTR record found[/dim]")

    if geo_data:
        if geo_data.get("error"):
            t.add_row("Geolocation", f"[red]{geo_data['error']}[/red]")
        else:
            loc_parts = [geo_data.get("cityName"), geo_data.get("regionName"), geo_data.get("countryName")]
            location = ", ".join(p for p in loc_parts if p)
            t.add_row("Location",    f"[white]{location}[/white]")
            t.add_row("Organization",f"[white]{geo_data.get('asnOrganization', '—')}[/white]")
            
            asn = geo_data.get("asn")
            t.add_row("ASN",         f"[cyan]AS{asn}[/cyan]" if asn else "[cyan]—[/cyan]")
            
            tzs = geo_data.get("timeZones")
            timezone = tzs[0] if tzs else "—"
            t.add_row("Timezone",    f"[dim]{timezone}[/dim]")
            
            lat = geo_data.get("latitude")
            lon = geo_data.get("longitude")
            if lat is not None and lon is not None:
                t.add_row("Coordinates",
                          f"[dim]{lat:.4f}°, {lon:.4f}°[/dim]")
                t.add_row("Map",
                          f"[link=https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=10/{lat}/{lon}]"
                          f"[blue underline]Open in OpenStreetMap[/blue underline][/link]")

    if whois_data:
        t.add_row("", "")  # spacer
        t.add_row("[dim]─ WHOIS / RDAP ─[/dim]", "")
        if whois_data.get("name"):
            t.add_row("Network Name", f"[white]{whois_data['name']}[/white]")
        if whois_data.get("org"):
            t.add_row("Registrant",   f"[white]{whois_data['org']}[/white]")
        if whois_data.get("country"):
            t.add_row("Country",      f"[white]{whois_data['country']}[/white]")
        if whois_data.get("start") and whois_data.get("end"):
            t.add_row("Address Range",
                      f"[dim]{whois_data['start']} — {whois_data['end']}[/dim]")
        if whois_data.get("registered"):
            t.add_row("Registered",   f"[dim]{whois_data['registered']}[/dim]")
        if whois_data.get("updated"):
            t.add_row("Last Updated", f"[dim]{whois_data['updated']}[/dim]")
        if whois_data.get("abuse"):
            t.add_row("Abuse Contact",f"[yellow]{whois_data['abuse']}[/yellow]")

    console.print(Panel(t, title="[bold]IP Intelligence (OSINT)[/bold]",
                        border_style="green", padding=(0, 1)))


def display_cli_equivalents(ip: str, net: Dict, is_public: bool):
    cmds = []
    cmds.append(("Reverse DNS", f"dig -x {ip}"))
    if is_public:
        cmds.append(("WHOIS",     f"whois {ip}"))
        cmds.append(("Ping",      f"ping -c 4 {ip}"))
        cmds.append(("Traceroute",f"traceroute {ip}"))
        cmds.append(("Nmap host", f"nmap {ip}"))
    if net and net["prefix"] < 32:
        cmds.append(("Subnet scan",
                     f"nmap -sn {net['network']}/{net['prefix']}"))
        cmds.append(("ipcalc",
                     f"ipcalc {net['network']}/{net['prefix']}"))

    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
    t.add_column("Label", style="dim", width=16)
    t.add_column("Command", style="bold cyan")
    for label, cmd in cmds:
        t.add_row(label, cmd)

    console.print(Panel(t, title="[bold]CLI Equivalents[/bold]",
                        border_style="dim", padding=(0, 1)))


# ─── COMMANDS ─────────────────────────────────────────────────────────────────

@click.group()
@click.version_option(VERSION, prog_name="iptool")
def cli():
    """IP Intelligence Tool — Professional network analysis CLI."""
    pass


@cli.command()
@click.argument("ip_input")
@click.option("--no-osint",  is_flag=True, help="Skip OSINT lookups (faster)")
@click.option("--no-binary", is_flag=True, help="Skip binary/hex section")
@click.option("--json",      "output_json", is_flag=True, help="Output raw JSON")
def analyze(ip_input, no_osint, no_binary, output_json):
    """Full analysis of an IP address or CIDR block.

    Examples:\n
      iptool analyze 8.8.8.8\n
      iptool analyze 192.168.1.0/24\n
      iptool analyze 10.0.0.1 --no-osint\n
      iptool analyze 8.8.8.8 --json
    """
    try:
        result = full_analyze(ip_input)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    if not result.get("valid"):
        console.print(f"[red]Invalid IP:[/red] {result.get('error', 'Unknown error')}")
        sys.exit(1)

    if output_json:
        click.echo(json.dumps(result, indent=2, default=str))
        return

    print_banner()
    display_core(result)
    display_network(result)
    if not no_binary:
        display_binary(result)
    display_flags(result)
    if not no_osint and HAS_REQUESTS:
        display_osint(result["ip"], result["scope"]["type"] == "PUBLIC")
    elif not HAS_REQUESTS:
        console.print("[dim]Install requests for OSINT: pip install requests[/dim]")
    display_cli_equivalents(result["ip"], result["network"],
                            result["scope"]["type"] == "PUBLIC")
    console.print()


@cli.command()
@click.argument("ip1")
@click.argument("ip2")
@click.option("--json", "output_json", is_flag=True, help="Output raw JSON")
def compare(ip1, ip2, output_json):
    """Compare two IP addresses side-by-side.

    Examples:\n
      iptool compare 8.8.8.8 1.1.1.1\n
      iptool compare 192.168.1.1 192.168.2.1
    """
    try:
        r1 = full_analyze(ip1)
        r2 = full_analyze(ip2)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    for r in [r1, r2]:
        if not r.get("valid"):
            console.print(f"[red]Invalid IP:[/red] {r.get('error')}")
            sys.exit(1)

    # Compute comparison fields
    same_class  = r1["class"]["class"] == r2["class"]["class"]
    same_scope  = r1["scope"]["type"]  == r2["scope"]["type"]
    same_subnet = (r1["network"]["network"] == r2["network"]["network"] and
                   r1["network"]["prefix"]  == r2["network"]["prefix"])

    ip_distance = abs(r1["binary"]["decimal"] - r2["binary"]["decimal"])

    # Binary diff
    b1 = r1["binary"]["full"]
    b2 = r2["binary"]["full"]
    diff_bits   = sum(a != b for a, b in zip(b1, b2))
    hamming     = diff_bits

    # Common ancestor (supernet)
    int1 = r1["binary"]["decimal"]
    int2 = r2["binary"]["decimal"]
    min_int = min(int1, int2)
    max_int = max(int1, int2)
    prefix = 32
    while prefix > 0:
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        if (min_int & mask) == (max_int & mask):
            break
        prefix -= 1
    ancestor_net = ipaddress.IPv4Network(f"{ipaddress.IPv4Address(min_int & ((0xFFFFFFFF << (32-prefix)) & 0xFFFFFFFF))}/{prefix}", strict=False)
    common_ancestor = str(ancestor_net)

    if output_json:
        click.echo(json.dumps({
            "ip1": r1, "ip2": r2,
            "same_class": same_class, "same_scope": same_scope,
            "same_subnet": same_subnet, "ip_distance": ip_distance,
            "hamming_distance": hamming, "common_ancestor": common_ancestor,
        }, indent=2, default=str))
        return

    print_banner()
    console.rule("[bold cyan]IP Comparison[/bold cyan]")
    console.print()

    # Side by side summary table
    t = Table(box=box.ROUNDED, border_style="cyan", padding=(0, 1))
    t.add_column("Field",    style="dim", width=18)
    t.add_column(f"IP 1: {r1['ip']}", style="cyan")
    t.add_column(f"IP 2: {r2['ip']}", style="magenta")

    def match(a, b):
        return "[green]✓[/green]" if a == b else "[red]✗[/red]"

    t.add_row("Class",
              r1["class"]["class"], r2["class"]["class"],
              )
    t.add_row("Scope",
              r1["scope"]["type"], r2["scope"]["type"])
    t.add_row("Network",
              r1["network"]["network"] + "/" + str(r1["network"]["prefix"]),
              r2["network"]["network"] + "/" + str(r2["network"]["prefix"]))
    t.add_row("Broadcast",
              r1["network"]["broadcast"], r2["network"]["broadcast"])
    t.add_row("Subnet Mask",
              r1["network"]["mask"], r2["network"]["mask"])
    t.add_row("Hex",
              r1["binary"]["hex"], r2["binary"]["hex"])
    t.add_row("Decimal",
              f"{r1['binary']['decimal']:,}", f"{r2['binary']['decimal']:,}")
    console.print(t)
    console.print()

    # Diff summary
    diff_t = Table(box=box.ROUNDED, show_header=False, border_style="yellow", padding=(0, 1))
    diff_t.add_column("Key",   style="dim", width=22)
    diff_t.add_column("Value")
    diff_t.add_row("Same class",        "[green]Yes[/green]" if same_class  else "[red]No[/red]")
    diff_t.add_row("Same scope",        "[green]Yes[/green]" if same_scope  else "[red]No[/red]")
    diff_t.add_row("Same subnet",       "[green]Yes[/green]" if same_subnet else "[red]No[/red]")
    diff_t.add_row("IP distance",       f"[white]{ip_distance:,}[/white] addresses apart")
    diff_t.add_row("Hamming distance",  f"[yellow]{hamming}[/yellow] bits differ")
    diff_t.add_row("Common ancestor",   f"[cyan]{common_ancestor}[/cyan]")
    console.print(Panel(diff_t, title="[bold]Comparison Results[/bold]",
                        border_style="yellow", padding=(0, 1)))

    # Binary diff visualization
    console.print()
    console.print(Panel.fit(
        f"[dim]IP 1:[/dim] [cyan]{r1['ip']}[/cyan]\n"
        f"[dim]IP 2:[/dim] [magenta]{r2['ip']}[/magenta]",
        title="[bold]Binary Diff[/bold]", border_style="magenta"
    ))

    diff_line_1 = Text()
    diff_line_2 = Text()
    for i, (bit1, bit2) in enumerate(zip(b1, b2)):
        if i > 0 and i % 8 == 0:
            diff_line_1.append(".")
            diff_line_2.append(".")
        if bit1 != bit2:
            diff_line_1.append(bit1, style="bold yellow on red")
            diff_line_2.append(bit2, style="bold yellow on red")
        else:
            diff_line_1.append(bit1, style="cyan" if bit1 == "1" else "dim")
            diff_line_2.append(bit2, style="magenta" if bit2 == "1" else "dim")

    console.print(diff_line_1)
    console.print(diff_line_2)
    console.print(f"\n[yellow]{hamming} bits differ[/yellow] (highlighted above)  "
                  f"[dim]Legend: [yellow on red]differing bits[/yellow on red][/dim]")
    console.print()


@cli.command()
@click.argument("network")
@click.option("--count", type=int, default=None, help="Number of subnets to create")
@click.option("--hosts", type=int, default=None, help="Required hosts per subnet")
@click.option("--max-display", type=int, default=32,
              help="Max subnets to display (default 32)")
@click.option("--json", "output_json", is_flag=True)
def subnet(network, count, hosts, max_display, output_json):
    """Subnet calculator — split a network by count or host requirement.

    Examples:\n
      iptool subnet 192.168.1.0/24 --count 4\n
      iptool subnet 10.0.0.0/16 --hosts 50\n
      iptool subnet 172.16.0.0/16 --count 8 --max-display 8
    """
    try:
        net = ipaddress.IPv4Network(network, strict=False)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    if not count and not hosts:
        console.print("[red]Error:[/red] Provide --count or --hosts")
        sys.exit(1)

    if hosts:
        # Find prefix that fits the host requirement
        host_bits = 0
        while (2 ** host_bits) - 2 < hosts:
            host_bits += 1
        new_prefix = 32 - host_bits
        if new_prefix < net.prefixlen:
            console.print(f"[red]Error:[/red] Parent network too small for {hosts} hosts per subnet")
            sys.exit(1)
        bits_borrowed = new_prefix - net.prefixlen
        total_subnets = 2 ** bits_borrowed
    else:
        bits_borrowed = 0
        while (2 ** bits_borrowed) < count:
            bits_borrowed += 1
        new_prefix = net.prefixlen + bits_borrowed
        if new_prefix > 32:
            console.print("[red]Error:[/red] Cannot subdivide further (prefix > /32)")
            sys.exit(1)
        total_subnets = 2 ** bits_borrowed

    subnets = list(net.subnets(new_prefix=new_prefix))
    display_count = min(len(subnets), max_display)

    if output_json:
        out = [{
            "index": i + 1,
            "network":    str(s.network_address),
            "broadcast":  str(s.broadcast_address),
            "first_host": str(s.network_address + 1) if new_prefix < 31 else str(s.network_address),
            "last_host":  str(s.broadcast_address - 1) if new_prefix < 31 else str(s.broadcast_address),
            "usable":     s.num_addresses - 2 if new_prefix < 31 else s.num_addresses,
        } for i, s in enumerate(subnets[:display_count])]
        click.echo(json.dumps({"subnets": out, "total": total_subnets,
                               "new_prefix": new_prefix}, indent=2))
        return

    print_banner()
    console.print(Panel(
        f"[cyan]{network}[/cyan]  →  [bold]{total_subnets}[/bold] subnets of "
        f"[cyan]/{new_prefix}[/cyan]  "
        f"([green]{subnets[0].num_addresses - 2:,}[/green] usable hosts each)\n"
        f"[dim]{bits_borrowed} bits borrowed from the host portion[/dim]",
        title="[bold]Subnet Calculator[/bold]", border_style="cyan"
    ))

    t = Table(box=box.ROUNDED, border_style="blue", padding=(0, 1))
    t.add_column("#",           style="dim", justify="right", width=4)
    t.add_column("Network",     style="cyan")
    t.add_column("First Host",  style="green")
    t.add_column("Last Host",   style="green")
    t.add_column("Broadcast",   style="dim")
    t.add_column("Usable",      justify="right", style="white")

    for i, s in enumerate(subnets[:display_count]):
        usable = s.num_addresses - 2 if new_prefix < 31 else s.num_addresses
        first  = str(s.network_address + 1) if new_prefix < 31 else str(s.network_address)
        last   = str(s.broadcast_address - 1) if new_prefix < 31 else str(s.broadcast_address)
        t.add_row(str(i + 1), f"{s.network_address}/{new_prefix}",
                  first, last, str(s.broadcast_address), f"{usable:,}")

    console.print(t)
    if total_subnets > max_display:
        console.print(f"[dim]Showing {display_count} of {total_subnets} subnets. "
                      f"Use --max-display to show more.[/dim]")
    console.print()


@cli.command()
@click.argument("parent_network")
@click.option("--hosts", "-h", multiple=True, type=int, required=True,
              help="Host requirements (can specify multiple, e.g. -h 50 -h 25 -h 10)")
@click.option("--names", "-n", multiple=True, type=str,
              help="Subnet names (optional, same order as --hosts)")
@click.option("--json", "output_json", is_flag=True)
def vlsm(parent_network, hosts, names, output_json):
    """VLSM planner — allocate subnets of different sizes from a parent block.

    Examples:\n
      iptool vlsm 192.168.1.0/24 -h 50 -h 25 -h 10 -h 6 -h 2\n
      iptool vlsm 10.0.0.0/24 -h 100 -h 50 -h 20 -n Engineering -n Marketing -n IoT
    """
    try:
        parent = ipaddress.IPv4Network(parent_network, strict=False)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    reqs = list(hosts)
    nms  = list(names) if names else [f"Subnet {i+1}" for i in range(len(reqs))]
    if len(nms) < len(reqs):
        nms += [f"Subnet {i+1+len(nms)}" for i in range(len(reqs) - len(nms))]

    # Sort descending by hosts (VLSM best practice)
    paired = sorted(zip(reqs, nms), key=lambda x: -x[0])
    reqs_sorted = [p[0] for p in paired]
    nms_sorted  = [p[1] for p in paired]

    allocations = []
    current = int(parent.network_address)
    parent_end = int(parent.broadcast_address)
    total_waste = 0
    error = None

    for req, name in zip(reqs_sorted, nms_sorted):
        host_bits = 0
        while (2 ** host_bits) - 2 < req:
            host_bits += 1
        prefix    = 32 - host_bits
        block_size = 2 ** host_bits
        if current + block_size - 1 > parent_end:
            error = f"Insufficient space for '{name}' ({req} hosts needed)"
            break
        actual_usable = block_size - 2
        waste = actual_usable - req
        total_waste += waste
        net_addr = ipaddress.IPv4Address(current)
        allocations.append({
            "name":        name,
            "required":    req,
            "network":     f"{net_addr}/{prefix}",
            "prefix":      prefix,
            "actual":      actual_usable,
            "waste":       waste,
        })
        current += block_size

    if output_json:
        click.echo(json.dumps({
            "parent": parent_network, "allocations": allocations,
            "total_waste": total_waste, "error": error,
        }, indent=2))
        return

    print_banner()
    console.print(Panel(
        f"Parent: [cyan]{parent_network}[/cyan]  "
        f"({parent.num_addresses:,} addresses)\n"
        f"Allocating [bold]{len(allocations)}[/bold] subnets",
        title="[bold]VLSM Planner[/bold]", border_style="cyan"
    ))

    t = Table(box=box.ROUNDED, border_style="blue", padding=(0, 1))
    t.add_column("Subnet Name",   style="bold white")
    t.add_column("Req. Hosts",    justify="right", style="dim")
    t.add_column("Assigned",      style="cyan")
    t.add_column("Prefix",        justify="center")
    t.add_column("Actual Usable", justify="right", style="green")
    t.add_column("Waste",         justify="right", style="yellow")

    for a in allocations:
        t.add_row(a["name"], str(a["required"]), a["network"],
                  f"/{a['prefix']}", str(a["actual"]), str(a["waste"]))

    console.print(t)
    console.print(f"\n[dim]Total wasted addresses:[/dim] [yellow]{total_waste}[/yellow]")
    if error:
        console.print(f"\n[red]✗ Error:[/red] {error}")
    else:
        console.print(f"[green]✓ All subnets allocated successfully[/green]")
    console.print()


@cli.command(name="range")
@click.argument("start_ip")
@click.argument("end_ip")
@click.option("--max-display", type=int, default=64,
              help="Max IPs to show in table (default 64)")
@click.option("--json", "output_json", is_flag=True)
def ip_range(start_ip, end_ip, max_display, output_json):
    """Walk and display all IPs between two addresses.

    Examples:\n
      iptool range 10.0.0.1 10.0.0.20\n
      iptool range 192.168.1.0 192.168.1.255 --max-display 10
    """
    try:
        start = ipaddress.IPv4Address(start_ip)
        end   = ipaddress.IPv4Address(end_ip)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    if start > end:
        console.print("[red]Error:[/red] Start IP must be ≤ End IP")
        sys.exit(1)

    start_int = int(start)
    end_int   = int(end)
    total     = end_int - start_int + 1
    display_n = min(total, max_display)

    ips = []
    for i in range(display_n):
        ip = ipaddress.IPv4Address(start_int + i)
        octets = [int(x) for x in str(ip).split(".")]
        binary = ".".join(format(o, "08b") for o in octets)
        hex_s  = "0x" + "".join(format(o, "02X") for o in octets)
        ips.append({"index": i+1, "ip": str(ip), "binary": binary, "hex": hex_s})

    if output_json:
        click.echo(json.dumps({"ips": ips, "total": total,
                               "truncated": total > max_display}, indent=2))
        return

    print_banner()
    console.print(Panel(
        f"Range: [cyan]{start_ip}[/cyan] → [cyan]{end_ip}[/cyan]\n"
        f"[bold]{total:,}[/bold] total addresses",
        title="[bold]IP Range Walker[/bold]", border_style="cyan"
    ))

    t = Table(box=box.ROUNDED, border_style="blue", padding=(0, 1))
    t.add_column("#",      style="dim", justify="right", width=5)
    t.add_column("IP",     style="cyan")
    t.add_column("Binary", style="dim")
    t.add_column("Hex",    style="yellow")
    for ip_info in ips:
        t.add_row(str(ip_info["index"]), ip_info["ip"],
                  ip_info["binary"], ip_info["hex"])

    console.print(t)
    if total > max_display:
        console.print(f"[dim]Showing {display_n} of {total:,} addresses. "
                      f"Use --max-display or --json for full output.[/dim]")
    console.print()


@cli.command()
@click.argument("blocks", nargs=-1, required=True)
@click.option("--json", "output_json", is_flag=True)
def supernet(blocks, output_json):
    """Find the smallest supernet containing all provided networks.

    Examples:\n
      iptool supernet 192.168.0.0/24 192.168.1.0/24 192.168.2.0/24\n
      iptool supernet 10.0.1.0/24 10.0.2.0/24
    """
    networks = []
    for block in blocks:
        try:
            networks.append(ipaddress.IPv4Network(block, strict=False))
        except Exception as e:
            console.print(f"[red]Error parsing '{block}':[/red] {e}")
            sys.exit(1)

    if len(networks) < 2:
        console.print("[red]Error:[/red] Provide at least 2 networks")
        sys.exit(1)

    result = ipaddress.collapse_addresses(networks)
    collapsed = list(result)
    supernet_net = ipaddress.collapse_addresses(networks)

    # Find common supernet covering all
    all_ints = []
    for net in networks:
        all_ints.append(int(net.network_address))
        all_ints.append(int(net.broadcast_address))
    min_int = min(all_ints)
    max_int = max(all_ints)

    prefix = 32
    while prefix > 0:
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        if (min_int & mask) == (max_int & mask):
            break
        prefix -= 1

    supernet_addr = ipaddress.IPv4Address(min_int & ((0xFFFFFFFF << (32-prefix)) & 0xFFFFFFFF))
    supernet_network = ipaddress.IPv4Network(f"{supernet_addr}/{prefix}", strict=False)
    input_addresses = sum(n.num_addresses for n in networks)
    extra = supernet_network.num_addresses - input_addresses

    if output_json:
        click.echo(json.dumps({
            "supernet":        str(supernet_network),
            "prefix":          prefix,
            "input_addresses": input_addresses,
            "extra_addresses": extra,
            "collapsed":       [str(n) for n in collapsed],
        }, indent=2))
        return

    print_banner()
    t = Table(box=box.ROUNDED, show_header=False, border_style="cyan", padding=(0, 1))
    t.add_column("Field", style="dim", width=22)
    t.add_column("Value")
    t.add_row("Supernet",         f"[bold cyan]{supernet_network}[/bold cyan]")
    t.add_row("Prefix Length",    f"/{prefix}")
    t.add_row("Total Addresses",  f"{supernet_network.num_addresses:,}")
    t.add_row("Input Addresses",  f"{input_addresses:,}")
    t.add_row("Extra Addresses",  f"[yellow]{extra:,}[/yellow]  "
                                  f"[dim](not in your input)[/dim]")
    t.add_row("Input Networks",   str(len(networks)))
    console.print(Panel(t, title="[bold]Supernetting[/bold]",
                        border_style="cyan", padding=(0, 1)))

    if extra > 0:
        console.print(f"\n[yellow]⚠ Warning:[/yellow] The supernet includes "
                      f"[bold]{extra:,}[/bold] additional addresses not in your input.")
    console.print()


@cli.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--export", type=click.Choice(["json", "csv", "table"]),
              default="table", help="Output format (default: table)")
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Output file path (default: print to stdout)")
@click.option("--no-invalid", is_flag=True, help="Skip invalid IPs from output")
def bulk(file_path, export, output, no_invalid):
    """Bulk analyze IPs from a .txt or .csv file.

    The file can contain one IP per line or comma-separated.
    Invalid entries are flagged but not skipped (unless --no-invalid is set).

    Examples:\n
      iptool bulk ips.txt\n
      iptool bulk ips.csv --export json --output results.json\n
      iptool bulk ips.txt --export csv -o results.csv
    """
    with open(file_path, "r") as f:
        raw = f.read()

    pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')
    found = list(dict.fromkeys(pattern.findall(raw)))  # deduplicate, preserve order

    if not found:
        console.print("[yellow]No IP addresses found in the file.[/yellow]")
        sys.exit(0)

    console.print(f"[dim]Found [bold]{len(found)}[/bold] unique IPs — analyzing...[/dim]")

    results = []
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  transient=True, console=console) as prog:
        task = prog.add_task(f"Processing {len(found)} IPs...", total=None)
        for ip_str in found:
            r = full_analyze(ip_str)
            results.append(r)
        prog.remove_task(task)

    if no_invalid:
        results = [r for r in results if r.get("valid")]

    if export == "json":
        out_str = json.dumps(results, indent=2, default=str)
        if output:
            with open(output, "w") as f:
                f.write(out_str)
            console.print(f"[green]✓[/green] Saved JSON to [cyan]{output}[/cyan]")
        else:
            click.echo(out_str)
        return

    if export == "csv":
        buf = StringIO()
        writer = csv.writer(buf)
        writer.writerow(["IP", "CIDR", "Valid", "Class", "Scope", "Network",
                         "Broadcast", "Total IPs", "Usable Hosts", "Bogon",
                         "Binary", "Hex"])
        for r in results:
            if not r.get("valid"):
                writer.writerow([r["input"], "", "INVALID"] + [""] * 9)
            else:
                net = r["network"]
                writer.writerow([
                    r["ip"],
                    f"{r['ip']}/{net['prefix']}",
                    "VALID",
                    r["class"]["class"],
                    r["scope"]["type"],
                    net["network"],
                    net["broadcast"],
                    net["total"],
                    net["usable"],
                    "YES" if r["bogon"] else "NO",
                    r["binary"]["dotted"],
                    r["binary"]["hex"],
                ])
        csv_str = buf.getvalue()
        if output:
            with open(output, "w") as f:
                f.write(csv_str)
            console.print(f"[green]✓[/green] Saved CSV to [cyan]{output}[/cyan]")
        else:
            click.echo(csv_str)
        return

    # Table output
    print_banner()
    t = Table(box=box.ROUNDED, border_style="cyan", padding=(0, 1))
    t.add_column("IP",        style="cyan", no_wrap=True)
    t.add_column("CIDR",      style="dim",  no_wrap=True)
    t.add_column("Class",     justify="center")
    t.add_column("Scope",     justify="center")
    t.add_column("Network",   style="dim",  no_wrap=True)
    t.add_column("Usable",    justify="right", style="green")
    t.add_column("Bogon",     justify="center")

    valid_count = 0
    bogon_count = 0
    for r in results:
        if not r.get("valid"):
            t.add_row(r["input"], "", "—", "[red]INVALID[/red]", "", "", "")
            continue
        valid_count += 1
        if r["bogon"]:
            bogon_count += 1
        scope_color = {"PUBLIC":"green","PRIVATE":"yellow","SPECIAL":"blue"}.get(
            r["scope"]["type"], "white")
        t.add_row(
            r["ip"],
            f"{r['ip']}/{r['network']['prefix']}",
            f"[{CLASS_COLORS.get(r['class']['class'],'white')}]{r['class']['class']}[/]",
            f"[{scope_color}]{r['scope']['type']}[/]",
            r["network"]["network"],
            f"{r['network']['usable']:,}",
            "[red]BOGON[/red]" if r["bogon"] else "[green]clean[/green]",
        )

    console.print(t)
    console.print(f"\n[bold]{len(results)}[/bold] total  "
                  f"[green]{valid_count} valid[/green]  "
                  f"[red]{len(results)-valid_count} invalid[/red]  "
                  f"[yellow]{bogon_count} bogons[/yellow]")
    console.print()


if __name__ == "__main__":
    cli()
