#!/usr/bin/env python3
"""
Enhanced Network Loop Monitor with SNMP and Vendor Detection
Real network monitoring with switch connectivity and detailed device information.
"""

# Standard library imports
import asyncio
import json
import os
import queue
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta

# Third-party imports
import dns.resolver
import dns.reversename
import ipaddress
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import networkx as nx
from networkx.drawing.layout import spring_layout
import numpy as np
import psutil
from scipy import stats
from scapy.all import (
    ARP, ICMP, IP, TCP, UDP,
    Ether, Raw, sniff, conf
)
from sklearn.ensemble import IsolationForest
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog

# Optional imports with fallbacks
HAS_NETIFACES = False
try:
    import netifaces
    HAS_NETIFACES = True
except ImportError:
    pass  # Will use psutil fallback for network interfaces

HAS_SNMP = False

try:
    from pysnmp.hlapi import (
        SnmpEngine,
        CommunityData,
        UdpTransportTarget,
        ContextData,
        ObjectType,
        ObjectIdentity,
        getCmd,
        nextCmd
    )
    HAS_SNMP = True
except ImportError:
    HAS_SNMP = False
    SnmpEngine = None
    CommunityData = None
    UdpTransportTarget = None
    ContextData = None
    ObjectType = None
    ObjectIdentity = None
    getCmd = None
    nextCmd = None

try:
    from mac_vendor_lookup import MacLookup
    HAS_MAC_LOOKUP = True
except ImportError:
    HAS_MAC_LOOKUP = False

class MACVendorLookup:
    """MAC address vendor information lookup"""
    
    def __init__(self):
        """MAC address vendor information lookup"""
        
        self.vendor_cache = {}
        if HAS_MAC_LOOKUP:
            try:
                self.mac_lookup = MacLookup()
                
                # Try to use existing database first
                cache_file = os.path.expanduser("~/.cache/mac-vendors.txt")
                if os.path.exists(cache_file):
                    print("Using cached MAC vendor database")
                    self.lookup_available = True
                else:
                    print("Initializing MAC vendor database (this may take a moment)...")
                    try:
                        # Run update in a new event loop
                        async def update_db():
                            await self.mac_lookup.async_lookup.update_vendors()
                        
                        loop = asyncio.new_event_loop()
                        asyncio.set_event_loop(loop)
                        try:
                            loop.run_until_complete(update_db())
                            print("SUCCESS: MAC vendor database updated successfully")
                            self.lookup_available = True
                        finally:
                            loop.close()
                    except Exception as update_error:
                        print(f"Note: Using basic vendor lookup (update failed: {update_error})")
                        print("You can manually update later using force_update_database()")
                        self.lookup_available = False
                
                # Test the lookup with known vendor MACs
                if self.lookup_available:
                    test_macs = [
                        'CC:46:D6:00:00:00',  # Cisco
                        '00:1A:11:00:00:00',  # Google
                        '00:14:22:00:00:00',  # Dell
                        '00:25:00:00:00:00',  # Apple
                    ]
                    
                    for test_mac in test_macs:
                        try:
                            self.mac_lookup.lookup(test_mac)
                            print("SUCCESS: MAC vendor lookup verified successfully")
                            break
                        except Exception:
                            continue
                    else:  # No successful lookups
                        print("Note: Using basic vendor lookup (cached database test failed)")
                        self.lookup_available = False
                    
            except Exception as e:
                print(f"Warning: Could not initialize MAC vendor lookup: {e}")
                print("Using fallback basic vendor lookup")
                self.lookup_available = False
        else:
            self.lookup_available = False
            print("Warning: mac_vendor_lookup not available - vendor information will be limited")
    
    def get_vendor(self, mac_address):
        """Get vendor information for a MAC address"""
        if not mac_address:
            return "Unknown"
        
        # Clean MAC address format
        mac = mac_address.upper().replace("-", ":").replace(".", ":")
        
        # Check cache first
        if mac in self.vendor_cache:
            return self.vendor_cache[mac]
        
        vendor = "Unknown"
        
        if self.lookup_available:
            try:
                vendor = self.mac_lookup.lookup(mac)
            except Exception as e:
                # If lookup fails, fall back to basic vendor lookup
                vendor = self.get_basic_vendor(mac)
        else:
            vendor = self.get_basic_vendor(mac)
        
        # Cache the result
        self.vendor_cache[mac] = vendor
        return vendor
    
    def get_basic_vendor(self, mac):
        """Basic vendor lookup using common OUI prefixes"""
        oui_map = {
            # Virtualization
            "00:50:56": "VMware",
            "00:0C:29": "VMware", 
            "00:05:69": "VMware",
            "08:00:27": "Oracle VirtualBox",
            "52:54:00": "QEMU/KVM",
            "00:16:3E": "Xen",
            "00:1C:42": "Parallels",
            
            # Microsoft
            "00:03:FF": "Microsoft",
            "00:12:3F": "Microsoft",
            "00:17:FA": "Microsoft Hyper-V",
            "00:15:5D": "Microsoft",
            "00:50:F2": "Microsoft",
            "00:1D:D8": "Microsoft",
            
            # Apple
            "F8:32:E4": "Apple",
            "3C:07:54": "Apple",
            "A4:83:E7": "Apple",
            "B8:E8:56": "Apple",
            "4C:32:75": "Apple",
            "70:56:81": "Apple",
            "00:23:DF": "Apple",
            "00:26:BB": "Apple",
            "D8:30:62": "Apple",
            "00:25:00": "Apple",
            "00:1C:B3": "Apple",
            "00:1E:52": "Apple",
            "00:1F:5B": "Apple",
            "00:21:E9": "Apple",
            
            # IoT/SBC
            "DC:A6:32": "Raspberry Pi",
            "B8:27:EB": "Raspberry Pi",
            "E4:5F:01": "Raspberry Pi",
            "28:CD:C1": "Raspberry Pi",
            
            # Network Hardware
            "00:E0:4C": "Realtek",
            "00:1B:21": "Intel",
            "00:15:17": "Intel",
            "3C:97:0E": "Intel",
            "04:0E:3C": "Intel",
            "A0:36:9F": "Intel",
            "00:50:B6": "Intel",
            "AC:1F:6B": "Intel",
            "00:D0:B7": "Intel",
            
            # Cisco
            "CC:46:D6": "Cisco",
            "00:01:42": "Cisco",
            "00:01:43": "Cisco",
            "00:01:96": "Cisco",
            "00:01:97": "Cisco",
            "00:02:16": "Cisco",
            "00:02:17": "Cisco",
            "00:1E:14": "Cisco",
            "00:1F:CA": "Cisco",
            "00:24:F7": "Cisco",
            "00:26:0A": "Cisco",
            "4C:71:0D": "Cisco",
            "E0:2F:6D": "Cisco",
            "00:1B:53": "Cisco",
            "D4:8C:B5": "Cisco",
            "00:25:84": "Cisco",
            "00:19:30": "Cisco",
            "00:13:C4": "Cisco",
            
            # Common Network Equipment
            "00:1A:11": "Google",
            "00:14:22": "Dell",
            "00:12:F2": "Brocade",
            "00:05:73": "Cisco Meraki",
            "00:18:0A": "Cisco Meraki",
            "00:1C:B3": "Apple",
            "B4:5D:50": "Aruba",
            "00:0B:86": "Aruba",
            "24:DE:C6": "Aruba",
            "94:B4:0F": "Aruba",
            "D8:C7:C8": "Aruba"
        }
        
        if mac and len(mac) >= 8:
            oui = mac[:8]  # First 3 bytes (XX:XX:XX format)
            return oui_map.get(oui, f"Unknown Vendor")
        
        return "Unknown"
    
    def force_update_database(self):
        """Force update the vendor database"""
        if not HAS_MAC_LOOKUP:
            return False, "mac_vendor_lookup library not available"
        
        try:
            import asyncio
            import os
            
            # Create cache directory if it doesn't exist
            cache_dir = os.path.expanduser("~/.cache")
            os.makedirs(cache_dir, exist_ok=True)
            
            async def update_async():
                self.mac_lookup = MacLookup()
                await self.mac_lookup.async_lookup.update_vendors()
                self.lookup_available = True
            
            # Run update in a new event loop
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(update_async())
                return True, "Vendor database updated successfully"
            finally:
                loop.close()
                
        except Exception as e:
            return False, f"Failed to update vendor database: {e}"

class SNMPManager:
    """SNMP manager for switch monitoring"""
    
    def __init__(self, gui_queue):
        self.gui_queue = gui_queue
        self.switches = []  # List of switch configurations
        self.monitoring = False
        
        # Common SNMP OIDs
        self.oids = {
            'sysDescr': '1.3.6.1.2.1.1.1.0',
            'sysName': '1.3.6.1.2.1.1.5.0',
            'ifTable': '1.3.6.1.2.1.2.2.1',
            'ifDescr': '1.3.6.1.2.1.2.2.1.2',
            'ifOperStatus': '1.3.6.1.2.1.2.2.1.8',
            'ifAdminStatus': '1.3.6.1.2.1.2.2.1.7',
            'dot1dTpFdbTable': '1.3.6.1.2.1.17.4.3.1',  # MAC address table
            'dot1dTpFdbAddress': '1.3.6.1.2.1.17.4.3.1.1',
            'dot1dTpFdbPort': '1.3.6.1.2.1.17.4.3.1.2',
            # Enhanced STP monitoring OIDs
            'dot1dStpPortState': '1.3.6.1.2.1.17.2.15.1.3',  # STP port state
            'dot1dStpTopChanges': '1.3.6.1.2.1.17.2.4.0',    # Number of topology changes
            'dot1dStpTimeSinceTopologyChange': '1.3.6.1.2.1.17.2.3.0',  # Time since last topology change
            'dot1dStpRootCost': '1.3.6.1.2.1.17.2.7.0',      # Root path cost
            'dot1dStpPortEnable': '1.3.6.1.2.1.17.2.15.1.4', # Port enabled/disabled status
            'dot1dBasePortTable': '1.3.6.1.2.1.17.1.4.1',    # Bridge port information
            # Interface statistics
            'ifInDiscards': '1.3.6.1.2.1.2.2.1.13',          # Input discards per interface
            'ifOutDiscards': '1.3.6.1.2.1.2.2.1.19',         # Output discards per interface
            'ifSpeed': '1.3.6.1.2.1.2.2.1.5',                # Interface speed
            'ifHighSpeed': '1.3.6.1.2.1.31.1.1.1.15',        # High speed interfaces (Gbps)
            'ifInOctets': '1.3.6.1.2.1.2.2.1.10',           # Inbound octets
            'ifOutOctets': '1.3.6.1.2.1.2.2.1.16',          # Outbound octets
            'ifInErrors': '1.3.6.1.2.1.2.2.1.14',           # Input errors
            'ifOutErrors': '1.3.6.1.2.1.2.2.1.20',          # Output errors
            'ifInUcastPkts': '1.3.6.1.2.1.2.2.1.11',        # Inbound unicast packets
            'ifOutUcastPkts': '1.3.6.1.2.1.2.2.1.17',       # Outbound unicast packets
            'ifInNUcastPkts': '1.3.6.1.2.1.2.2.1.12',       # Inbound non-unicast packets
            'ifOutNUcastPkts': '1.3.6.1.2.1.2.2.1.18',      # Outbound non-unicast packets
            # Interface status and configuration
            'ifAdminStatus': '1.3.6.1.2.1.2.2.1.7',         # Administrative status
            'ifOperStatus': '1.3.6.1.2.1.2.2.1.8',          # Operational status
            'ifType': '1.3.6.1.2.1.2.2.1.3',                # Interface type
            'ifMtu': '1.3.6.1.2.1.2.2.1.4',                 # Interface MTU
            'ifPhysAddress': '1.3.6.1.2.1.2.2.1.6',         # Interface MAC address
            # Error counters
            'dot3StatsAlignmentErrors': '1.3.6.1.2.1.10.7.2.1.2',   # Alignment errors
            'dot3StatsFCSErrors': '1.3.6.1.2.1.10.7.2.1.3',         # FCS errors
            'dot3StatsSingleCollisionFrames': '1.3.6.1.2.1.10.7.2.1.4',  # Single collision frames
            'dot3StatsMultipleCollisionFrames': '1.3.6.1.2.1.10.7.2.1.5',  # Multiple collision frames
            'dot3StatsDeferredTransmissions': '1.3.6.1.2.1.10.7.2.1.7',  # Deferred transmissions
            'dot3StatsLateCollisions': '1.3.6.1.2.1.10.7.2.1.8',    # Late collisions
            'dot3StatsExcessiveCollisions': '1.3.6.1.2.1.10.7.2.1.9',  # Excessive collisions
        }
    
    def add_switch(self, ip, community='public', version=2):
        """Add a switch to monitor (legacy method for backward compatibility)"""
        switch_config = {
            'ip': ip,
            'community': community,
            'version': version,
            'status': 'unknown',
            'ports': {},
            'mac_table': {},
            'last_update': None
        }
        self.switches.append(switch_config)
        return len(self.switches) - 1
    
    def add_switch_enhanced(self, ip, version, auth_data):
        """Add a switch with enhanced authentication support (v1/v2c/v3)"""
        switch_config = {
            'ip': ip,
            'version': version,
            'status': 'unknown',
            'ports': {},
            'mac_table': {},
            'last_update': None,
            'auth_data': auth_data.copy()
        }
        
        # For backward compatibility, set community for v1/v2c
        if version in [1, 2]:
            switch_config['community'] = auth_data.get('community', 'public')
        
        self.switches.append(switch_config)
        return len(self.switches) - 1
    
    def remove_switch(self, index):
        """Remove a switch from monitoring"""
        if 0 <= index < len(self.switches):
            del self.switches[index]
    
    def snmp_get(self, ip, community, oid, version=2, auth_data=None):
        """Perform SNMP GET operation with v1/v2c/v3 support"""
        if not HAS_SNMP:
            raise Exception("pysnmp not available")
        
        try:
            # Configure authentication based on version
            if version == 3:
                if not auth_data:
                    raise Exception("Authentication data required for SNMP v3")
                auth = self.create_v3_auth(auth_data)
            elif version == 1:
                auth = CommunityData(community, mpModel=0)
            else:  # version 2
                auth = CommunityData(community, mpModel=1)
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                auth,
                UdpTransportTarget((ip, 161)),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False,
                ignoreNonIncreasingOid=False):
                
                if errorIndication:
                    raise Exception(f"SNMP error: {errorIndication}")
                elif errorStatus:
                    raise Exception(f"SNMP error: {errorStatus.prettyPrint()}")
                else:
                    for varBind in varBinds:
                        return str(varBind[1])
        except Exception as e:
            raise Exception(f"SNMP GET failed: {e}")
    
    def create_v3_auth(self, auth_data):
        """Create SNMP v3 authentication object"""
        from pysnmp.hlapi import UsmUserData
        from pysnmp.proto.rfc1902 import OctetString
        from pysnmp.hlapi import usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol
        from pysnmp.hlapi import usmDESPrivProtocol, usmAesCfb128Protocol
        
        username = auth_data['username']
        
        # Authentication protocol
        auth_protocol = None
        auth_key = None
        if auth_data.get('auth_protocol') == 'MD5':
            auth_protocol = usmHMACMD5AuthProtocol
            auth_key = auth_data.get('auth_password', '')
        elif auth_data.get('auth_protocol') == 'SHA':
            auth_protocol = usmHMACSHAAuthProtocol
            auth_key = auth_data.get('auth_password', '')
        
        # Privacy protocol
        priv_protocol = None
        priv_key = None
        if auth_data.get('priv_protocol') == 'DES':
            priv_protocol = usmDESPrivProtocol
            priv_key = auth_data.get('priv_password', '')
        elif auth_data.get('priv_protocol') == 'AES':
            priv_protocol = usmAesCfb128Protocol
            priv_key = auth_data.get('priv_password', '')
        
        return UsmUserData(
            userName=username,
            authKey=auth_key,
            privKey=priv_key,
            authProtocol=auth_protocol,
            privProtocol=priv_protocol
        )
    
    def snmp_walk(self, ip, community, oid, version=2, auth_data=None):
        """Perform SNMP WALK operation with v1/v2c/v3 support"""
        if not HAS_SNMP:
            raise Exception("pysnmp not available")
        
        results = []
        try:
            # Configure authentication based on version
            if version == 3:
                if not auth_data:
                    raise Exception("Authentication data required for SNMP v3")
                auth = self.create_v3_auth(auth_data)
            elif version == 1:
                auth = CommunityData(community, mpModel=0)
            else:  # version 2
                auth = CommunityData(community, mpModel=1)
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                auth,
                UdpTransportTarget((ip, 161)),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False,
                ignoreNonIncreasingOid=False):
                
                if errorIndication:
                    break
                elif errorStatus:
                    break
                else:
                    for varBind in varBinds:
                        results.append((str(varBind[0]), str(varBind[1])))
        except Exception as e:
            raise Exception(f"SNMP WALK failed: {e}")
        
        return results
    
    def get_switch_info(self, switch_config):
        """Get basic switch information with enhanced authentication"""
        try:
            ip = switch_config['ip']
            version = switch_config['version']
            community = switch_config.get('community', 'public')
            auth_data = switch_config.get('auth_data')
            
            # Get system information
            sys_descr = self.snmp_get(ip, community, self.oids['sysDescr'], version, auth_data)
            sys_name = self.snmp_get(ip, community, self.oids['sysName'], version, auth_data)
            
            switch_config['sys_descr'] = sys_descr
            switch_config['sys_name'] = sys_name
            switch_config['status'] = 'online'
            
            return True
        except Exception as e:
            switch_config['status'] = 'offline'
            switch_config['error'] = str(e)
            return False
    
    def get_port_status(self, switch_config):
        """Get enhanced port status information with smart filtering"""
        try:
            ip = switch_config['ip']
            version = switch_config['version']
            community = switch_config.get('community', 'public')
            auth_data = switch_config.get('auth_data')
            
            # Get basic interface information
            if_descr_results = self.snmp_walk(ip, community, self.oids['ifDescr'], version, auth_data)
            if_oper_results = self.snmp_walk(ip, community, self.oids['ifOperStatus'], version, auth_data)
            if_admin_results = self.snmp_walk(ip, community, self.oids['ifAdminStatus'], version, auth_data)
            
            # Get interface speeds
            if_speed_results = self.snmp_walk(ip, community, self.oids['ifSpeed'], version, auth_data)
            if_high_speed_results = self.snmp_walk(ip, community, self.oids['ifHighSpeed'], version, auth_data)
            
            # Get interface statistics
            if_in_octets = self.snmp_walk(ip, community, self.oids['ifInOctets'], version, auth_data)
            if_out_octets = self.snmp_walk(ip, community, self.oids['ifOutOctets'], version, auth_data)
            if_in_errors = self.snmp_walk(ip, community, self.oids['ifInErrors'], version, auth_data)
            if_out_errors = self.snmp_walk(ip, community, self.oids['ifOutErrors'], version, auth_data)
            
            # Get interface type and configuration
            if_type_results = self.snmp_walk(ip, community, self.oids['ifType'], version, auth_data)
            if_mtu_results = self.snmp_walk(ip, community, self.oids['ifMtu'], version, auth_data)
            if_phys_addr = self.snmp_walk(ip, community, self.oids['ifPhysAddress'], version, auth_data)
            
            # Get error statistics
            if_alignment_errors = self.snmp_walk(ip, community, self.oids['dot3StatsAlignmentErrors'], version, auth_data)
            if_fcs_errors = self.snmp_walk(ip, community, self.oids['dot3StatsFCSErrors'], version, auth_data)
            if_collisions = self.snmp_walk(ip, community, self.oids['dot3StatsExcessiveCollisions'], version, auth_data)
            
            ports = {}
            
            # Process interface descriptions and basic status - FILTER OUT VIRTUAL INTERFACES
            for oid, value in if_descr_results:
                if_index = oid.split('.')[-1]
                
                # Filter out virtual/management interfaces to show only physical ports
                description = value.lower()
                
                # Skip virtual interfaces
                if any(skip_pattern in description for skip_pattern in [
                    'vlan', 'loopback', 'management', 'cpu', 'stack', 'control',
                    'internal', 'null', 'tunnel', 'virtual', 'lag', 'port-channel',
                    'bridge', 'switching', 'router', 'bypass', 'unused', 'reserved'
                ]):
                    continue
                
                # Skip interfaces that look like management (common patterns)
                if any(mgmt_pattern in description for mgmt_pattern in [
                    'mgmt', 'oob', 'console', 'aux', 'serial'
                ]):
                    continue
                
                # Only include interfaces that look like real switch ports
                # Common patterns: GigabitEthernet, FastEthernet, TenGigE, Ethernet, etc.
                if not any(port_pattern in description for port_pattern in [
                    'ethernet', 'gigabit', 'fast', 'ten', 'forty', 'hundred',
                    'eth', 'ge', 'fe', 'te', 'xe', 'qe', 'he', 'sfp', 'sfp+',
                    'port', 'interface'
                ]):
                    # If it doesn't match common port patterns, check if it's numbered (like Port1, Interface2)
                    import re
                    if not re.search(r'(port|interface|eth)\s*\d+', description, re.IGNORECASE):
                        continue
                
                ports[if_index] = {
                    'description': value,  # Keep original description
                    'interface_index': if_index,
                    'statistics': {
                        'in_octets': 0,
                        'out_octets': 0,
                        'in_errors': 0,
                        'out_errors': 0,
                        'alignment_errors': 0,
                        'fcs_errors': 0,
                        'collisions': 0
                    },
                    'history': {
                        'utilization': deque(maxlen=60),  # 1 hour of minute samples
                        'errors': deque(maxlen=60)
                    }
                }
            
            # Process operational status
            for oid, value in if_oper_results:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    status_map = {'1': 'up', '2': 'down', '3': 'testing'}
                    ports[if_index]['oper_status'] = status_map.get(value, 'unknown')
            
            # Process administrative status
            for oid, value in if_admin_results:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    status_map = {'1': 'up', '2': 'down', '3': 'testing'}
                    ports[if_index]['admin_status'] = status_map.get(value, 'unknown')
            
            # Process interface speeds
            for oid, value in if_speed_results:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    speed = int(value)
                    # Check for high speed interfaces
                    for high_oid, high_value in if_high_speed_results:
                        if high_oid.split('.')[-1] == if_index:
                            high_speed = int(high_value)
                            if high_speed > 0:
                                speed = high_speed * 1000000000  # Convert Gbps to bps
                                break
                    ports[if_index]['speed'] = speed
            
            # Process interface types and additional filtering
            for oid, value in if_type_results:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    type_map = {
                        '6': 'ethernet',
                        '53': 'virtualEthernet',
                        '117': 'gigabitEthernet',
                        '131': 'tunnel',
                        '135': 'l2vlan',
                        '136': 'l3ipvlan',
                        '24': 'softwareLoopback',
                        '71': 'ieee80211',
                        '161': 'ieee8023adLag'
                    }
                    interface_type = type_map.get(value, f"other({value})")
                    ports[if_index]['type'] = interface_type
                    
                    # Additional filtering based on interface type
                    # Remove virtual interfaces that might have passed description filtering
                    if interface_type in ['virtualEthernet', 'tunnel', 'l2vlan', 'l3ipvlan', 
                                        'softwareLoopback', 'ieee8023adLag']:
                        del ports[if_index]
                        continue
            
            # Process MTU
            for oid, value in if_mtu_results:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['mtu'] = int(value)
            
            # Process statistics
            for oid, value in if_in_octets:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['in_octets'] = int(value)
            
            for oid, value in if_out_octets:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['out_octets'] = int(value)
            
            for oid, value in if_in_errors:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['in_errors'] = int(value)
            
            for oid, value in if_out_errors:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['out_errors'] = int(value)
            
            # Process error counters
            for oid, value in if_alignment_errors:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['alignment_errors'] = int(value)
            
            for oid, value in if_fcs_errors:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['fcs_errors'] = int(value)
            
            for oid, value in if_collisions:
                if_index = oid.split('.')[-1]
                if if_index in ports:
                    ports[if_index]['statistics']['collisions'] = int(value)
            
            # Calculate port utilization and update history
            current_time = datetime.now()
            for if_index, port_info in ports.items():
                if 'speed' in port_info and port_info['speed'] > 0:
                    in_rate = port_info['statistics']['in_octets'] * 8  # bits
                    out_rate = port_info['statistics']['out_octets'] * 8  # bits
                    utilization = ((in_rate + out_rate) / port_info['speed']) * 100
                    port_info['utilization'] = min(100, utilization)  # Cap at 100%
                    
                    # Update history
                    port_info['history']['utilization'].append((current_time, utilization))
                    error_rate = sum([
                        port_info['statistics']['in_errors'],
                        port_info['statistics']['out_errors'],
                        port_info['statistics']['alignment_errors'],
                        port_info['statistics']['fcs_errors'],
                        port_info['statistics']['collisions']
                    ])
                    port_info['history']['errors'].append((current_time, error_rate))
            
            switch_config['ports'] = ports
            
            # Debug information about port filtering
            total_interfaces = len(if_descr_results)
            filtered_ports = len(ports)
            
            self.gui_queue.put({
                'type': 'status',
                'data': f"Switch {ip}: Found {filtered_ports} physical ports out of {total_interfaces} total interfaces"
            })
            
            # Analyze port status for potential issues
            self.analyze_port_health(switch_config)
            
            return True
            
        except Exception as e:
            switch_config['port_error'] = str(e)
            return False
    
    def analyze_port_health(self, switch_config):
        """Analyze port health and detect potential issues"""
        try:
            current_time = datetime.now()
            ports = switch_config['ports']
            
            for if_index, port_info in ports.items():
                issues = []
                
                # Check port status
                if port_info['admin_status'] == 'up' and port_info['oper_status'] == 'down':
                    issues.append({
                        'type': 'PORT_STATUS_MISMATCH',
                        'severity': 'warning',
                        'message': f"Port administratively enabled but operationally down"
                    })
                
                # Check error rates
                if 'statistics' in port_info:
                    stats = port_info['statistics']
                    total_errors = (stats['in_errors'] + stats['out_errors'] +
                                 stats['alignment_errors'] + stats['fcs_errors'] +
                                 stats['collisions'])
                    
                    if total_errors > 0:
                        issues.append({
                            'type': 'PORT_ERRORS',
                            'severity': 'warning' if total_errors > 100 else 'info',
                            'message': f"Port experiencing errors: {total_errors} total errors"
                        })
                
                # Check utilization
                if 'utilization' in port_info:
                    util = port_info['utilization']
                    if util > 80:
                        issues.append({
                            'type': 'HIGH_UTILIZATION',
                            'severity': 'warning',
                            'message': f"Port utilization at {util:.1f}%"
                        })
                
                # Analyze error history for trends
                if 'history' in port_info:
                    error_history = port_info['history']['errors']
                    if len(error_history) >= 2:
                        recent_errors = [e[1] for e in error_history[-5:]]  # Last 5 samples
                        if all(e > 0 for e in recent_errors) and recent_errors[-1] > recent_errors[0]:
                            issues.append({
                                'type': 'INCREASING_ERRORS',
                                'severity': 'warning',
                                'message': f"Port showing increasing error trend"
                            })
                
                # Add issues to port info
                if issues:
                    port_info['issues'] = issues
                    
                    # Send alerts for significant issues
                    for issue in issues:
                        if issue['severity'] in ['warning', 'critical']:
                            self.gui_queue.put({
                                'type': 'alert',
                                'data': {
                                    'timestamp': current_time.isoformat(),
                                    'switch_ip': switch_config['ip'],
                                    'port': port_info['description'],
                                    'type': issue['type'],
                                    'severity': issue['severity'],
                                    'message': issue['message']
                                }
                            })
        
        except Exception as e:
            switch_config['port_analysis_error'] = str(e)
    
    def get_mac_table(self, switch_config):
        """Get MAC address table from switch with enhanced flooding detection"""
        try:
            ip = switch_config['ip']
            version = switch_config['version']
            community = switch_config.get('community', 'public')
            auth_data = switch_config.get('auth_data')
            
            # Get MAC address table
            mac_results = self.snmp_walk(ip, community, self.oids['dot1dTpFdbAddress'], version, auth_data)
            port_results = self.snmp_walk(ip, community, self.oids['dot1dTpFdbPort'], version, auth_data)
            
            mac_table = {}
            port_mac_count = defaultdict(int)  # Track MACs per port for flooding detection
            
            # Process MAC addresses
            for oid, value in mac_results:
                mac_index = oid.split('.')[-6:]  # Last 6 octets are MAC
                mac_hex = [f"{int(octet):02x}" for octet in mac_index]
                mac_address = ":".join(mac_hex)
                mac_table[mac_address] = {'learned_from': oid}
            
            # Process port associations with flooding detection
            for oid, value in port_results:
                mac_index = '.'.join(oid.split('.')[-6:])
                port_number = value
                port_mac_count[port_number] += 1
                
                for mac_addr, mac_info in mac_table.items():
                    if mac_index in mac_info['learned_from']:
                        mac_info['port'] = port_number
                        break
            
            # Check for MAC flooding indicators
            total_macs = len(mac_table)
            if total_macs > 0:
                for port, mac_count in port_mac_count.items():
                    # Alert if a port has an unusually high percentage of total MACs
                    mac_percentage = (mac_count / total_macs) * 100
                    if mac_percentage > 80:  # More than 80% of MACs on one port
                        switch_config['mac_flood_alert'] = {
                            'port': port,
                            'mac_count': mac_count,
                            'total_macs': total_macs,
                            'percentage': mac_percentage
                        }
            
            switch_config['mac_table'] = mac_table
            switch_config['port_mac_count'] = dict(port_mac_count)
            return True
            
        except Exception as e:
            switch_config['mac_error'] = str(e)
            return False

    def get_stp_status(self, switch_config):
        """Get enhanced STP status information"""
        try:
            ip = switch_config['ip']
            version = switch_config['version']
            community = switch_config.get('community', 'public')
            auth_data = switch_config.get('auth_data')
            
            # Get STP information
            stp_info = {}
            
            # Get topology change count
            top_changes = self.snmp_get(ip, community, self.oids['dot1dStpTopChanges'], version, auth_data)
            stp_info['topology_changes'] = int(top_changes) if top_changes else 0
            
            # Get time since last topology change
            time_since_change = self.snmp_get(ip, community, self.oids['dot1dStpTimeSinceTopologyChange'], version, auth_data)
            stp_info['time_since_change'] = int(time_since_change) if time_since_change else 0
            
            # Get root path cost
            root_cost = self.snmp_get(ip, community, self.oids['dot1dStpRootCost'], version, auth_data)
            stp_info['root_cost'] = int(root_cost) if root_cost else 0
            
            # Get port states
            port_states = self.snmp_walk(ip, community, self.oids['dot1dStpPortState'], version, auth_data)
            port_status = {}
            
            for oid, state in port_states:
                port_index = oid.split('.')[-1]
                # STP port states: 1-disabled, 2-blocking, 3-listening, 4-learning, 5-forwarding
                state_map = {
                    '1': 'disabled',
                    '2': 'blocking',
                    '3': 'listening',
                    '4': 'learning',
                    '5': 'forwarding'
                }
                port_status[port_index] = state_map.get(state, 'unknown')
            
            stp_info['port_states'] = port_status
            
            # Check for potential loop indicators
            self.analyze_stp_health(switch_config, stp_info)
            
            switch_config['stp_info'] = stp_info
            return True
            
        except Exception as e:
            switch_config['stp_error'] = str(e)
            return False
    
    def analyze_stp_health(self, switch_config, stp_info):
        """Analyze STP health and detect potential loops"""
        try:
            # Track historical topology changes
            current_time = datetime.now()
            if 'topology_history' not in switch_config:
                switch_config['topology_history'] = deque(maxlen=100)
            
            if 'last_topology_count' in switch_config:
                old_count = switch_config['last_topology_count']
                new_count = stp_info['topology_changes']
                
                if new_count > old_count:
                    # New topology change detected
                    switch_config['topology_history'].append({
                        'time': current_time,
                        'change_count': new_count - old_count
                    })
                    
                    # Analyze topology change rate
                    recent_changes = sum(1 for change in switch_config['topology_history']
                                      if (current_time - change['time']).seconds < 300)  # Last 5 minutes
                    
                    if recent_changes >= 5:  # More than 5 changes in 5 minutes
                        switch_config['stp_alert'] = {
                            'type': 'TOPOLOGY_INSTABILITY',
                            'changes_5min': recent_changes,
                            'message': f"Frequent topology changes detected: {recent_changes} changes in the last 5 minutes"
                        }
            
            switch_config['last_topology_count'] = stp_info['topology_changes']
            
            # Analyze port state distribution
            forwarding_ports = sum(1 for state in stp_info['port_states'].values() if state == 'forwarding')
            blocking_ports = sum(1 for state in stp_info['port_states'].values() if state == 'blocking')
            
            if blocking_ports == 0 and forwarding_ports > 1:
                # No blocking ports might indicate a loop
                switch_config['stp_alert'] = {
                    'type': 'NO_BLOCKING_PORTS',
                    'message': f"Potential loop risk: All {forwarding_ports} ports are forwarding with no blocking ports"
                }
            
            # Check for rapid state changes
            if 'previous_port_states' in switch_config:
                changed_ports = []
                for port, state in stp_info['port_states'].items():
                    if (port in switch_config['previous_port_states'] and 
                        switch_config['previous_port_states'][port] != state):
                        changed_ports.append(port)
                
                if changed_ports:
                    switch_config['port_state_changes'] = {
                        'time': current_time,
                        'ports': changed_ports
                    }
            
            switch_config['previous_port_states'] = stp_info['port_states'].copy()
            
        except Exception as e:
            switch_config['stp_analysis_error'] = str(e)
    
    def monitor_switches(self):
        """Monitor all configured switches with enhanced loop detection"""
        while self.monitoring:
            for switch_config in self.switches:
                try:
                    # Get basic info
                    self.get_switch_info(switch_config)
                    
                    # Get port status
                    self.get_port_status(switch_config)
                    
                    # Get MAC table with flooding detection
                    self.get_mac_table(switch_config)
                    
                    # Get STP status and analyze topology
                    self.get_stp_status(switch_config)
                    
                    # Check for port flapping
                    self.check_port_flapping(switch_config)
                    
                    # Process any detected issues
                    self.process_loop_indicators(switch_config)
                    
                    switch_config['last_update'] = datetime.now()
                    
                    # Send update to GUI
                    self.gui_queue.put({
                        'type': 'snmp_update',
                        'data': switch_config.copy()
                    })
                    
                except Exception as e:
                    error_msg = f"SNMP monitoring error for {switch_config['ip']}: {e}"
                    self.gui_queue.put({
                        'type': 'error',
                        'data': error_msg
                    })
                
                time.sleep(5)  # Delay between switch polls
            
            time.sleep(30)  # Delay between full cycles
    
    def check_port_flapping(self, switch_config):
        """Check for port flapping conditions"""
        try:
            current_time = datetime.now()
            
            # Initialize port history if not exists
            if 'port_history' not in switch_config:
                switch_config['port_history'] = defaultdict(list)
            
            # Get current port states
            for port_num, port_info in switch_config.get('ports', {}).items():
                current_state = {
                    'oper_status': port_info.get('oper_status'),
                    'admin_status': port_info.get('admin_status'),
                    'time': current_time
                }
                
                port_history = switch_config['port_history'][port_num]
                port_history.append(current_state)
                
                # Keep only last 5 minutes of history
                cutoff_time = current_time - timedelta(minutes=5)
                while port_history and port_history[0]['time'] < cutoff_time:
                    port_history.pop(0)
                
                # Check for flapping (frequent state changes)
                if len(port_history) >= 3:
                    state_changes = sum(1 for i in range(1, len(port_history))
                                     if port_history[i]['oper_status'] != port_history[i-1]['oper_status'])
                    
                    if state_changes >= 3:  # 3 or more state changes in 5 minutes
                        switch_config['port_flap_alert'] = {
                            'port': port_num,
                            'changes': state_changes,
                            'time_window': '5 minutes',
                            'current_status': current_state['oper_status']
                        }
        
        except Exception as e:
            switch_config['port_flap_error'] = str(e)
    
    def process_loop_indicators(self, switch_config):
        """Process and correlate various loop indicators"""
        try:
            alerts = []
            
            # Check MAC flooding alerts
            if 'mac_flood_alert' in switch_config:
                alerts.append({
                    'type': 'MAC_FLOODING',
                    'severity': 'critical',
                    'message': f"MAC flooding detected on port {switch_config['mac_flood_alert']['port']} "
                             f"({switch_config['mac_flood_alert']['mac_count']} MACs, "
                             f"{switch_config['mac_flood_alert']['percentage']:.1f}% of total)"
                })
            
            # Check STP alerts
            if 'stp_alert' in switch_config:
                alerts.append({
                    'type': switch_config['stp_alert']['type'],
                    'severity': 'warning',
                    'message': switch_config['stp_alert']['message']
                })
            
            # Check port flapping
            if 'port_flap_alert' in switch_config:
                alerts.append({
                    'type': 'PORT_FLAPPING',
                    'severity': 'warning',
                    'message': f"Port {switch_config['port_flap_alert']['port']} is flapping: "
                             f"{switch_config['port_flap_alert']['changes']} state changes in "
                             f"{switch_config['port_flap_alert']['time_window']}"
                })
            
            # Send alerts to GUI
            for alert in alerts:
                self.gui_queue.put({
                    'type': 'alert',
                    'data': {
                        'switch_ip': switch_config['ip'],
                        'timestamp': datetime.now().isoformat(),
                        **alert
                    }
                })
        
        except Exception as e:
            switch_config['alert_processing_error'] = str(e)
    
    def start_monitoring(self):
        """Start SNMP monitoring"""
        if not HAS_SNMP:
            raise Exception("pysnmp library not available")
        
        if not self.switches:
            raise Exception("No switches configured for monitoring")
        
        self.monitoring = True
        monitor_thread = threading.Thread(target=self.monitor_switches, daemon=True)
        monitor_thread.start()
        return monitor_thread
    
    def stop_monitoring(self):
        """Stop SNMP monitoring"""
        self.monitoring = False

class BaseTopology:
    """Base class for network topology visualization with ML enhancements"""
    
    def __init__(self, gui_queue, colors=None):
        self.gui_queue = gui_queue
        self.graph = nx.Graph()
        self.device_info = {}
        self.alert_nodes = set()
        self.positions = {}
        self.last_update = datetime.now()
        
        # ML-related attributes
        self.node_features = {}
        self.node_clusters = {}
        self.traffic_patterns = defaultdict(lambda: deque(maxlen=100))
        self.connection_strength = defaultdict(float)
        
        # Loop detection attributes
        self.loop_candidates = set()
        self.spanning_tree = None
        self.bridge_edges = set()
        
        # Initialize anomaly detector
        try:
            from sklearn.ensemble import IsolationForest
            self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
            self.anomaly_features = []
        except ImportError:
            self.anomaly_detector = None
            self.anomaly_features = []
        
        # Set default colors if none provided
        self.colors = colors or {
            'node': {
                'normal': '#2ecc71',
                'alert': '#e74c3c',
                'highlight': '#f39c12',
                'loop_risk': '#ff6b6b'
            },
            'edge': {
                'normal': '#95a5a6',
                'alert': '#e74c3c',
                'highlight': '#3498db',
                'loop_risk': '#ff6b6b'
            }
        }
        
        # DNS cache
        self.hostname_cache = {}
        self.reverse_dns_cache = {}
    
    def add_device(self, device_id, device_type=None, vendor=None, hostname=None, traffic_rate=None):
        """Add or update device in topology with improved positioning"""
        try:
            # Validate inputs
            if not device_id:
                return False
                
            # Create node attributes with defaults
            node_attrs = {
                'type': device_type or 'endpoint',
                'vendor': vendor or 'Unknown Device',
                'hostname': hostname or str(device_id),
                'last_seen': datetime.now(),
                'ports': set(),
                'alerts': [],
                'traffic_rate': max(0, traffic_rate if traffic_rate is not None else 0),
                'connections': set(),
                'ip_addresses': set()
            }
            
            # Update existing node
            if device_id in self.graph:
                current_attrs = self.graph.nodes[device_id]
                # Preserve existing sets/collections
                node_attrs['ports'] = current_attrs.get('ports', set())
                node_attrs['alerts'] = current_attrs.get('alerts', [])
                node_attrs['connections'] = current_attrs.get('connections', set())
                node_attrs['ip_addresses'] = current_attrs.get('ip_addresses', set())
                
                # Update node attributes
                self.graph.nodes[device_id].update(node_attrs)
                
                # Update position if it exists
                if self.positions and device_id in self.positions:
                    # Add small jitter to prevent stagnation
                    jitter = np.random.uniform(-0.05, 0.05, 2)
                    self.positions[device_id] += jitter
                    
            else:
                # Add new node
                self.graph.add_node(device_id, **node_attrs)
                
                # Initialize or update positions
                if not self.positions:
                    # First node - center it
                    self.positions = {device_id: np.array([0.0, 0.0])}
                else:
                    # Position new node relative to existing nodes
                    existing_positions = np.array(list(self.positions.values()))
                    center = np.mean(existing_positions, axis=0)
                    
                    # Calculate radius based on number of nodes
                    n_nodes = len(self.graph)
                    radius = 0.5 * np.sqrt(n_nodes / np.pi)
                    
                    # Position on circle with random angle
                    angle = np.random.uniform(0, 2*np.pi)
                    pos = center + radius * np.array([np.cos(angle), np.sin(angle)])
                    
                    # Add random jitter
                    jitter = np.random.uniform(-0.1, 0.1, 2)
                    self.positions[device_id] = pos + jitter
            
            # Update node features for ML
            self.node_features[device_id] = self.get_node_features(device_id)
            
            # Trigger layout update if needed
            if len(self.graph) > 1:
                self.update_layout()
            
            return True
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding device to topology: {e}"
            })
            return False
    
    def add_connection(self, source_id, dest_id, port=None):
        """Add connection between devices"""
        try:
            if source_id not in self.graph:
                self.add_device(source_id)
            if dest_id not in self.graph:
                self.add_device(dest_id)
            
            # Add or update edge
            if self.graph.has_edge(source_id, dest_id):
                edge_data = self.graph[source_id][dest_id]
                if port:
                    edge_data['ports'].add(port)
            else:
                self.graph.add_edge(source_id, dest_id, ports=set([port]) if port else set())
            
            return True
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding connection to topology: {e}"
            })
            return False
    
    def add_alert(self, device_id, alert_type, message, severity='warning'):
        """Add alert to device"""
        try:
            if device_id in self.graph:
                self.graph.nodes[device_id]['alerts'].append({
                    'type': alert_type,
                    'message': message,
                    'severity': severity,
                    'time': datetime.now()
                })
                self.alert_nodes.add(device_id)
                return True
            return False
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding alert to topology: {e}"
            })
            return False
    
    def get_hostname(self, ip_address):
        """Get hostname for IP address with caching"""
        try:
            if ip_address in self.hostname_cache:
                return self.hostname_cache[ip_address]
            
            # Try reverse DNS
            if ip_address in self.reverse_dns_cache:
                return self.reverse_dns_cache[ip_address]
            
            try:
                addr = dns.reversename.from_address(ip_address)
                hostname = str(dns.resolver.resolve(addr, "PTR")[0]).rstrip('.')
                self.reverse_dns_cache[ip_address] = hostname
                return hostname
            except:
                self.reverse_dns_cache[ip_address] = ip_address
                return ip_address
                
        except Exception as e:
            return ip_address
    
    def get_node_features(self, node):
        """Extract ML features for node with improved robustness"""
        try:
            node_data = self.graph.nodes[node]
            features = []
            
            # Traffic patterns (ensure non-negative)
            traffic_rate = max(0, node_data.get('traffic_rate', 0))
            features.append(np.log1p(traffic_rate))
            
            # Connection patterns
            degree = self.graph.degree(node)
            features.append(np.log1p(degree))
            
            # Loop risk features
            loop_risk_score = self.calculate_loop_risk(node)
            features.append(loop_risk_score)
            
            # Centrality measures for loop detection
            try:
                betweenness = nx.betweenness_centrality(self.graph, normalized=True).get(node, 0)
                features.append(betweenness)
            except:
                features.append(0)
            
            # Traffic type distribution with safety checks
            traffic_patterns = self.traffic_patterns[node]
            total_packets = len(traffic_patterns) if isinstance(traffic_patterns, (list, deque)) else 0
            if total_packets > 0:
                broadcast_count = sum(1 for p in traffic_patterns if isinstance(p, str) and p == 'broadcast')
                broadcast_ratio = broadcast_count / total_packets
                features.append(broadcast_ratio)
            else:
                features.append(0)
            
            # Alert history with validation
            alerts = node_data.get('alerts', [])
            if isinstance(alerts, list):
                alert_count = len(alerts)
            else:
                alert_count = 0
            features.append(np.log1p(alert_count))
            
            # Device type encoding with validation
            device_type = str(node_data.get('type', 'unknown')).lower()
            type_encoding = {
                'switch': 1.0,
                'router': 0.8,
                'server': 0.6,
                'endpoint': 0.4,
                'unknown': 0.2
            }
            features.append(type_encoding.get(device_type, 0.2))
            
            # Connection strength with safety checks
            edges = list(self.graph.edges(node))
            if edges:
                strengths = [self.connection_strength[edge] for edge in edges]
                avg_strength = np.mean([s for s in strengths if isinstance(s, (int, float))])
                features.append(max(0, avg_strength))  # Ensure non-negative
            else:
                features.append(0)
            
            # Ensure all features are numeric and finite
            features = [float(f) if np.isfinite(f) else 0.0 for f in features]
            return np.array(features)
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error extracting node features: {e}"
            })
            return np.zeros(8)  # Updated feature count
    
    def calculate_loop_risk(self, node):
        """Calculate loop risk score for a node using graph algorithms"""
        try:
            if len(self.graph) < 3:
                return 0.0
            
            # Check if node is in multiple cycles
            cycles = list(nx.simple_cycles(self.graph.to_directed()))
            node_cycle_count = sum(1 for cycle in cycles if node in cycle)
            
            # Normalize by total possible cycles
            max_cycles = len(list(self.graph.nodes())) - 2 if len(self.graph) > 2 else 1
            cycle_ratio = node_cycle_count / max_cycles
            
            # Check for redundant paths (multiple paths to same destination)
            redundant_paths = 0
            neighbors = list(self.graph.neighbors(node))
            for i, neighbor1 in enumerate(neighbors):
                for neighbor2 in neighbors[i+1:]:
                    try:
                        paths = list(nx.all_simple_paths(self.graph, neighbor1, neighbor2, cutoff=3))
                        if len(paths) > 1:  # Multiple paths exist
                            redundant_paths += 1
                    except:
                        continue
            
            # Calculate final risk score
            degree_factor = min(1.0, self.graph.degree(node) / 10.0)  # Higher degree = higher risk
            risk_score = (cycle_ratio * 0.6 + 
                         (redundant_paths / max(1, len(neighbors))) * 0.3 + 
                         degree_factor * 0.1)
            
            return min(1.0, risk_score)
            
        except Exception:
            return 0.0
    
    def detect_potential_loops(self, snmp_manager=None):
        """Detect potential loops with SNMP switch port correlation"""
        try:
            potential_loops = []
            
            # Method 1: Find cycles in the graph
            if self.graph.is_directed():
                cycles = list(nx.simple_cycles(self.graph))
            else:
                # For undirected graphs, find minimum cycle basis
                try:
                    cycles = nx.minimum_cycle_basis(self.graph)
                except:
                    cycles = []
            
            for cycle in cycles:
                if len(cycle) >= 3:  # Valid loop
                    loop_info = {
                        'type': 'DETECTED_CYCLE',
                        'nodes': cycle,
                        'risk_level': 'high' if len(cycle) <= 4 else 'medium',
                        'description': f'Potential loop detected involving {len(cycle)} devices'
                    }
                    
                    # Add SNMP port correlation if available
                    if snmp_manager:
                        loop_info['switch_ports'] = self.correlate_loop_with_snmp_ports(cycle, snmp_manager)
                    
                    potential_loops.append(loop_info)
            
            # Method 2: Find bridges and articulation points
            bridges = list(nx.bridges(self.graph))
            articulation_points = list(nx.articulation_points(self.graph))
            
            # Mark non-bridge edges as potential loop contributors
            all_edges = set(self.graph.edges())
            non_bridge_edges = all_edges - set(bridges)
            
            for edge in non_bridge_edges:
                # Check if removing this edge would break the graph
                temp_graph = self.graph.copy()
                temp_graph.remove_edge(*edge)
                if nx.is_connected(temp_graph):
                    loop_info = {
                        'type': 'REDUNDANT_PATH',
                        'edge': edge,
                        'nodes': list(edge),
                        'risk_level': 'medium',
                        'description': f'Redundant connection between {edge[0]} and {edge[1]}'
                    }
                    
                    # Add SNMP port correlation if available
                    if snmp_manager:
                        loop_info['switch_ports'] = self.correlate_loop_with_snmp_ports(list(edge), snmp_manager)
                    
                    potential_loops.append(loop_info)
            
            # Method 3: Check for spanning tree violations
            if len(self.graph) > 1 and nx.is_connected(self.graph):
                mst = nx.minimum_spanning_tree(self.graph)
                extra_edges = set(self.graph.edges()) - set(mst.edges())
                
                for edge in extra_edges:
                    loop_info = {
                        'type': 'MST_VIOLATION',
                        'edge': edge,
                        'nodes': list(edge),
                        'risk_level': 'low',
                        'description': f'Non-spanning tree edge: potential backup path or loop'
                    }
                    
                    # Add SNMP port correlation if available
                    if snmp_manager:
                        loop_info['switch_ports'] = self.correlate_loop_with_snmp_ports(list(edge), snmp_manager)
                    
                    potential_loops.append(loop_info)
            
            # Method 4: SNMP-specific loop detection
            if snmp_manager:
                snmp_loops = self.detect_snmp_loops(snmp_manager)
                potential_loops.extend(snmp_loops)
            
            return potential_loops
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error in loop detection: {e}"
            })
            return []
    
    def correlate_loop_with_snmp_ports(self, loop_nodes, snmp_manager):
        """Correlate detected loops with specific switch ports via SNMP"""
        try:
            port_correlations = []
            
            for switch_config in snmp_manager.switches:
                if switch_config.get('status') != 'online':
                    continue
                
                switch_ip = switch_config['ip']
                mac_table = switch_config.get('mac_table', {})
                ports = switch_config.get('ports', {})
                
                # Check if any loop nodes are connected to this switch
                switch_involvement = []
                
                for node in loop_nodes:
                    # For L2 topology, node is MAC address
                    if node in mac_table:
                        port_info = mac_table[node]
                        port_num = port_info.get('port')
                        if port_num and port_num in ports:
                            port_details = ports[port_num]
                            switch_involvement.append({
                                'node': node,
                                'switch_ip': switch_ip,
                                'port': port_num,
                                'port_description': port_details.get('description', f'Port {port_num}'),
                                'port_status': port_details.get('oper_status', 'unknown'),
                                'errors': port_details.get('statistics', {}).get('in_errors', 0) + 
                                         port_details.get('statistics', {}).get('out_errors', 0)
                            })
                
                if len(switch_involvement) >= 2:
                    # Multiple loop nodes on same switch - potential loop
                    port_correlations.append({
                        'switch_ip': switch_ip,
                        'switch_name': switch_config.get('sys_name', switch_ip),
                        'involved_ports': switch_involvement,
                        'loop_risk': 'high',
                        'recommendation': f"Check ports {[p['port'] for p in switch_involvement]} on switch {switch_ip} for potential loop"
                    })
            
            return port_correlations
            
        except Exception as e:
            return []
    
    def detect_snmp_loops(self, snmp_manager):
        """Detect loops using SNMP-specific information"""
        try:
            snmp_loops = []
            
            for switch_config in snmp_manager.switches:
                if switch_config.get('status') != 'online':
                    continue
                
                switch_ip = switch_config['ip']
                ports = switch_config.get('ports', {})
                stp_info = switch_config.get('stp_info', {})
                
                # Check for rapid STP topology changes
                if stp_info.get('topology_changes', 0) > 10:
                    snmp_loops.append({
                        'type': 'STP_INSTABILITY',
                        'switch_ip': switch_ip,
                        'risk_level': 'high',
                        'description': f"Switch {switch_ip} has {stp_info['topology_changes']} STP topology changes",
                        'recommendation': "Investigate STP configuration and potential loops"
                    })
                
                # Check for MAC address flapping (same MAC on multiple ports)
                mac_table = switch_config.get('mac_table', {})
                mac_port_mapping = {}
                
                for mac, info in mac_table.items():
                    port = info.get('port')
                    if port:
                        if mac not in mac_port_mapping:
                            mac_port_mapping[mac] = []
                        mac_port_mapping[mac].append(port)
                
                flapping_macs = {mac: ports_list for mac, ports_list in mac_port_mapping.items() if len(ports_list) > 1}
                
                if flapping_macs:
                    snmp_loops.append({
                        'type': 'MAC_FLAPPING',
                        'switch_ip': switch_ip,
                        'flapping_macs': flapping_macs,
                        'risk_level': 'high',
                        'description': f"Switch {switch_ip} has {len(flapping_macs)} MAC addresses appearing on multiple ports",
                        'recommendation': "MAC address flapping detected - likely indicates a loop"
                    })
            
            return snmp_loops
            
        except Exception as e:
            return []
    
    def create_clean_circular_layout(self, nodes_list):
        """Create a clean circular layout for small networks"""
        pos = {}
        n = len(nodes_list)
        
        # Sort nodes by device type for consistent positioning
        def get_device_priority(node):
            node_data = self.graph.nodes[node]
            device_type = node_data.get('type', 'host')
            # Infrastructure devices first, then switches, routers, then hosts
            if device_type == 'infrastructure':
                return 0
            elif device_type == 'switch':
                return 1
            elif device_type == 'router':
                return 2
            else:
                return 3
        
        sorted_nodes = sorted(nodes_list, key=get_device_priority)
        
        if n <= 3:
            # Special positioning for very small networks
            if n == 3:
                positions = [
                    np.array([0.0, 0.8]),    # Top
                    np.array([-0.7, -0.4]),  # Bottom left
                    np.array([0.7, -0.4])   # Bottom right
                ]
            else:  # n == 2 handled above
                positions = [np.array([0.0, 0.0]), np.array([0.8, 0.0])]
            
            for i, node in enumerate(sorted_nodes):
                pos[node] = positions[i]
        else:
            # Circular layout with infrastructure at center
            infrastructure_nodes = [node for node in sorted_nodes 
                                  if self.graph.nodes[node].get('type') in ['infrastructure', 'switch', 'router']]
            host_nodes = [node for node in sorted_nodes 
                         if self.graph.nodes[node].get('type') not in ['infrastructure', 'switch', 'router']]
            
            # Place infrastructure devices in center
            if infrastructure_nodes:
                if len(infrastructure_nodes) == 1:
                    pos[infrastructure_nodes[0]] = np.array([0.0, 0.0])
                else:
                    for i, node in enumerate(infrastructure_nodes):
                        angle = 2 * np.pi * i / len(infrastructure_nodes)
                        radius = 0.3
                        pos[node] = np.array([radius * np.cos(angle), radius * np.sin(angle)])
            
            # Place host devices in outer circle
            if host_nodes:
                for i, node in enumerate(host_nodes):
                    angle = 2 * np.pi * i / len(host_nodes)
                    radius = 0.9
                    pos[node] = np.array([radius * np.cos(angle), radius * np.sin(angle)])
        
        return pos
    
    def calculate_network_layout(self):
        """Calculate clean, stable network layout for live monitoring"""
        try:
            nodes_list = list(self.graph.nodes())
            
            if len(nodes_list) == 0:
                return {}
            elif len(nodes_list) == 1:
                return {nodes_list[0]: np.array([0.0, 0.0])}
            elif len(nodes_list) == 2:
                return {
                    nodes_list[0]: np.array([-0.6, 0.0]),
                    nodes_list[1]: np.array([0.6, 0.0])
                }
            elif len(nodes_list) <= 8:
                # For small networks, use a clean circular layout
                return self.create_clean_circular_layout(nodes_list)
            
            # Use force-directed layout with network-specific weights
            pos = None
            
            # Try different layout algorithms based on graph properties
            if nx.is_connected(self.graph):
                # For connected graphs, use spring layout with custom weights
                edge_weights = {}
                for edge in self.graph.edges():
                    # Weight edges based on traffic and loop risk
                    weight = 1.0
                    
                    # Increase weight for high-traffic edges
                    strength = self.connection_strength.get(edge, 0)
                    if strength > 0.5:
                        weight *= 0.5  # Shorter edges for high traffic
                    
                    # Check if edge is part of a potential loop
                    temp_graph = self.graph.copy()
                    temp_graph.remove_edge(*edge)
                    if nx.is_connected(temp_graph):  # Removing edge doesn't disconnect graph
                        weight *= 0.3  # Much shorter for potential loop edges
                    
                    edge_weights[edge] = weight
                
                # Apply weights to graph
                for edge, weight in edge_weights.items():
                    self.graph.edges[edge]['weight'] = weight
                
                # Use spring layout with custom parameters
                pos = spring_layout(
                    self.graph,
                    k=1.5,  # Optimal distance between nodes
                    iterations=100,
                    weight='weight',
                    scale=1.0,
                    seed=42
                )
                
                # Post-process positions to highlight important nodes
                for node in nodes_list:
                    loop_risk = self.calculate_loop_risk(node)
                    if loop_risk > 0.7:
                        # Move high-risk nodes towards center for visibility
                        center = np.array([0.0, 0.0])
                        pos[node] = pos[node] * 0.7 + center * 0.3
            
            else:
                # For disconnected graphs, use component-based layout
                components = list(nx.connected_components(self.graph))
                pos = {}
                
                # Layout each component separately
                component_positions = []
                for i, component in enumerate(components):
                    subgraph = self.graph.subgraph(component)
                    if len(component) == 1:
                        component_pos = {list(component)[0]: np.array([0.0, 0.0])}
                    else:
                        component_pos = spring_layout(subgraph, k=1, iterations=50)
                    
                    # Offset component position
                    offset_x = (i % 3) * 2.0 - 1.0  # Arrange in grid
                    offset_y = (i // 3) * 2.0 - 1.0
                    
                    for node, position in component_pos.items():
                        pos[node] = position + np.array([offset_x, offset_y])
                    
                    component_positions.append(pos)
            
            # Apply final adjustments
            if pos:
                # Ensure no overlapping nodes
                positions = {}
                for node, position in pos.items():
                    # Add small jitter to prevent exact overlaps
                    jitter = np.random.uniform(-0.02, 0.02, 2)
                    positions[node] = position + jitter
                
                # Scale to fit in [-1.2, 1.2] range
                all_positions = np.array(list(positions.values()))
                if len(all_positions) > 0:
                    min_pos = all_positions.min(axis=0)
                    max_pos = all_positions.max(axis=0)
                    range_pos = max_pos - min_pos
                    range_pos[range_pos == 0] = 1  # Avoid division by zero
                    
                    # Scale and center
                    target_range = 2.0  # [-1, 1] range
                    scale_factor = target_range / np.max(range_pos)
                    
                    for node in positions:
                        centered_pos = positions[node] - (min_pos + max_pos) / 2
                        positions[node] = centered_pos * scale_factor
                
                return positions
            
            # Fallback to circular layout
            return nx.circular_layout(self.graph, scale=1.0)
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error calculating network layout: {e}"
            })
            # Emergency fallback
            return nx.spring_layout(self.graph, k=1, iterations=50)
    
    def get_node_color(self, node):
        """Get color for node based on status, alerts, and loop risk"""
        try:
            node_data = self.graph.nodes[node]
            
            # Check for alerts first
            if node in self.alert_nodes:
                return self.colors['node']['alert']
            
            # Check for loop risk
            loop_risk = self.calculate_loop_risk(node)
            if loop_risk > 0.7:
                return self.colors['node']['loop_risk']
            elif loop_risk > 0.4:
                return self.colors['node']['highlight']
            
            # Use cluster information if available
            if hasattr(self, 'node_clusters') and node in self.node_clusters:
                cluster = self.node_clusters[node]
                if cluster == -1:  # Noise points in DBSCAN
                    return self.colors['node']['highlight']
                elif cluster % 3 == 0:
                    return self.colors['node']['normal']
                elif cluster % 3 == 1:
                    return '#3498db'  # Blue for second cluster
                else:
                    return '#9b59b6'  # Purple for third cluster
            
            # Fallback to traffic-based coloring
            if node_data.get('traffic_rate', 0) > 1000:
                return self.colors['node']['highlight']
            
            return self.colors['node']['normal']
        except:
            return self.colors['node']['normal']
    
    def get_node_size(self, node):
        """Get size for node based on traffic"""
        try:
            node_data = self.graph.nodes[node]
            base_size = 600
            traffic_rate = node_data.get('traffic_rate', 0)
            if traffic_rate > 1000:
                return base_size * 1.5
            elif traffic_rate > 500:
                return base_size * 1.2
            return base_size
        except:
            return 600
    
    def get_edge_color(self, edge):
        """Get color for edge based on status"""
        try:
            if edge[0] in self.alert_nodes or edge[1] in self.alert_nodes:
                return self.colors['edge']['alert']
            # Check for high traffic on either end
            node0_data = self.graph.nodes[edge[0]]
            node1_data = self.graph.nodes[edge[1]]
            if (node0_data.get('traffic_rate', 0) > 1000 or 
                node1_data.get('traffic_rate', 0) > 1000):
                return self.colors['edge']['highlight']
            return self.colors['edge']['normal']
        except:
            return self.colors['edge']['normal']
    
    def draw(self, ax):
        """Draw the network topology with enhanced layout and loop detection"""
        try:
            ax.clear()
            
            if len(self.graph.nodes()) == 0:
                ax.text(0.5, 0.5, 'Waiting for network data...',
                       horizontalalignment='center',
                       verticalalignment='center',
                       transform=ax.transAxes)
                return
            
            # Update layout periodically
            current_time = datetime.now()
            if not hasattr(self, 'last_layout_update') or \
               (current_time - self.last_layout_update).total_seconds() > 5:
                
                self.positions = self.calculate_network_layout()
                
                # Detect potential loops and update alerts
                # Pass SNMP manager if available for enhanced loop detection
                snmp_manager = getattr(self.gui_queue, 'snmp_manager', None) if hasattr(self.gui_queue, 'snmp_manager') else None
                potential_loops = self.detect_potential_loops(snmp_manager)
                for loop_info in potential_loops:
                    if loop_info['risk_level'] == 'high':
                        if 'nodes' in loop_info:
                            for node in loop_info['nodes']:
                                self.alert_nodes.add(node)
                        elif 'edge' in loop_info:
                            self.alert_nodes.add(loop_info['edge'][0])
                            self.alert_nodes.add(loop_info['edge'][1])
                        
                        # Send alert to GUI
                            self.gui_queue.put({
                            'type': 'alert',
                            'data': {
                                'type': loop_info['type'],
                                'severity': 'warning' if loop_info['risk_level'] == 'medium' else 'critical',
                                'message': loop_info['description'],
                                'timestamp': current_time.isoformat(),
                                'loop_risk': loop_info['risk_level']
                            }
                        })
                
                self.last_layout_update = current_time
            
            # Draw edges with enhanced visibility
            edge_colors = []
            edge_widths = []
            
            for edge in self.graph.edges():
                color = self.get_edge_color(edge)
                width = self.connection_strength[edge] * 2 + 1  # Scale width by connection strength
                edge_colors.append(color)
                edge_widths.append(width)
            
            # Draw curved edges for better visibility
            for (node1, node2), color, width in zip(self.graph.edges(), edge_colors, edge_widths):
                pos1 = self.positions[node1]
                pos2 = self.positions[node2]
                
                # Create curved path
                rad = 0.2 if width > 2 else 0.1
                connectionstyle = f"arc3,rad={rad}"
                
                ax.annotate("",
                           xy=pos2, xycoords='data',
                           xytext=pos1, textcoords='data',
                           arrowprops=dict(arrowstyle="-",
                                         color=color,
                                         alpha=0.6,
                                         connectionstyle=connectionstyle,
                                         linewidth=width))
            
            # Draw nodes with ML-based clustering colors
            node_colors = []
            node_sizes = []
            
            for node in self.graph.nodes():
                color = self.get_node_color(node)
                size = self.get_node_size(node)
                node_colors.append(color)
                node_sizes.append(size)
            
            nx.draw_networkx_nodes(self.graph, self.positions, ax=ax,
                                 node_color=node_colors,
                                 node_size=node_sizes,
                                 alpha=0.8)
            
            # Add improved labels with background
            labels = self.get_node_labels()
            
            # Draw labels with better visibility
            for node, label in labels.items():
                x, y = self.positions[node]
                ax.text(x, y, label,
                       fontsize=8,
                       fontweight='bold',
                       horizontalalignment='center',
                       verticalalignment='center',
                       bbox=dict(facecolor='white',
                               edgecolor='none',
                               alpha=0.7,
                               pad=0.5))
            
            ax.set_title(self.get_title())
            ax.axis('off')
            
            # Set reasonable bounds with padding
            ax.set_xlim(-1.3, 1.3)
            ax.set_ylim(-1.3, 1.3)
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error drawing topology: {e}"
            })

class Layer2Topology(BaseTopology):
    """Layer 2 (MAC-level) topology visualization"""
    
    def get_node_labels(self):
        """Get clean, concise node labels for Layer 2 view"""
        labels = {}
        for node in self.graph.nodes():
            node_data = self.graph.nodes[node]
            
            # Start with device type or vendor
            device_type = node_data.get('type', 'host')
            vendor = node_data.get('vendor', 'Unknown')
            
            # Create clean label based on device type
            if device_type in ['infrastructure', 'switch']:
                # For switches, show vendor + "Switch"
                if vendor and vendor.lower() not in ['unknown', 'unknown device']:
                    main_label = f"{vendor}\nSwitch"
                else:
                    main_label = "Switch"
            elif device_type == 'router':
                # For routers, show vendor + "Router"
                if vendor and vendor.lower() not in ['unknown', 'unknown device']:
                    main_label = f"{vendor}\nRouter"
                else:
                    main_label = "Router"
            else:
                # For hosts, show short MAC or vendor
                if vendor and vendor.lower() not in ['unknown', 'unknown device']:
                    main_label = vendor
                else:
                    # Show first 6 characters of MAC
                    main_label = node[:8] if len(node) > 8 else node
            
            # Add loop risk indicator if significant
            loop_risk = self.calculate_loop_risk(node)
            if loop_risk > 0.7:
                main_label += "\n[HIGH LOOP RISK]"
            elif loop_risk > 0.4:
                main_label += "\n[MEDIUM LOOP RISK]"
            
            # Add alert indicator
            if node in self.alert_nodes:
                main_label += "\n[ALERT]"
            
            labels[node] = main_label
        return labels
    
    def get_title(self):
        return "Layer 2 Network Topology (Loop Detection Enabled)"
        
    def update_layout(self):
        """Update the network layout using stable positioning for Layer 2"""
        # Use the parent class's calculate_network_layout method which is more stable
        self.positions = self.calculate_network_layout()
        
        # Apply simple clustering for visualization
        try:
            nodes_list = list(self.graph.nodes())
            if len(nodes_list) > 2:
                # Simple clustering based on traffic patterns and vendor
                self.node_clusters = {}
                for node in nodes_list:
                    node_data = self.graph.nodes[node]
                    traffic_rate = node_data.get('traffic_rate', 0)
                    vendor = node_data.get('vendor', 'Unknown')
                    
                    # Cluster by vendor first, then by traffic
                    if 'cisco' in vendor.lower() or 'hp' in vendor.lower() or 'juniper' in vendor.lower():
                        cluster = 1  # Network equipment
                    elif traffic_rate > 10:
                        cluster = 2  # High traffic devices
                    else:
                        cluster = 0  # Regular devices
                    
                    self.node_clusters[node] = cluster
            else:
                self.node_clusters = {node: 0 for node in nodes_list}
        except Exception:
            # Fallback clustering
            self.node_clusters = {node: 0 for node in self.graph.nodes()}

class Layer3Topology(BaseTopology):
    """Layer 3 (IP-level) topology visualization"""
    
    def get_node_labels(self):
        """Get node labels for Layer 3 view"""
        labels = {}
        for node in self.graph.nodes():
            node_data = self.graph.nodes[node]
            label_parts = []
            
            # Add hostname if available
            if node_data.get('hostname') and node_data['hostname'].lower() not in ['unknown', node]:
                label_parts.append(node_data['hostname'])
            
            # Add IP address
            if node_data.get('ip_addresses'):
                ips = sorted(node_data['ip_addresses'])
                label_parts.append(ips[0])  # Show primary IP
                if len(ips) > 1:
                    label_parts.append(f"+{len(ips)-1} more")
            
            # Add routing info if available
            if node_data.get('routes'):
                routes = len(node_data['routes'])
                label_parts.append(f"{routes} routes")
            
            # Add traffic info
            if node_data.get('traffic_rate', 0) > 100:
                label_parts.append(f"{node_data['traffic_rate']/1000:.1f}K pps")
            
            if node in self.alert_nodes:
                label_parts.append("[ALERT]")
            
            labels[node] = "\n".join(label_parts)
        return labels
    
    def get_title(self):
        return "Layer 3 Network Topology"
        
    def update_layout(self):
        """Update the network layout using stable positioning for Layer 3"""
        # Use the parent class's calculate_network_layout method which is more stable
        self.positions = self.calculate_network_layout()
        
        # Apply simple clustering for visualization based on IP subnets
        try:
            nodes_list = list(self.graph.nodes())
            if len(nodes_list) > 2:
                self.node_clusters = {}
            for node in nodes_list:
                    node_data = self.graph.nodes[node]
                    traffic_rate = node_data.get('traffic_rate', 0)
                    
                    # Cluster by IP subnet patterns
                    try:
                        ip_parts = node.split('.')
                        if len(ip_parts) >= 3:
                            subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}"
                            if subnet.startswith('192.168'):
                                cluster = 0  # Private network
                            elif subnet.startswith('10.'):
                                cluster = 1  # Enterprise network
                            elif subnet.startswith('172.'):
                                cluster = 2  # Corporate network
                            elif traffic_rate > 10:
                                cluster = 3  # High traffic devices
                            else:
                                cluster = 4  # Other/public networks
                        else:
                            cluster = 4  # Unknown/invalid IP
                    except:
                        cluster = 4  # Fallback cluster
                    
                    self.node_clusters[node] = cluster
            else:
                self.node_clusters = {node: 0 for node in nodes_list}
        except Exception:
            # Fallback clustering
            self.node_clusters = {node: 0 for node in self.graph.nodes()}

class NetworkTopology:
    """Combined network topology management"""
    
    def __init__(self, gui_queue):
        self.gui_queue = gui_queue
        
        # Get colors from GUI queue
        try:
            colors = gui_queue.get_nowait()['colors']['topology']
        except:
            colors = {
                'node': {
                    'normal': '#2ecc71',
                    'alert': '#e74c3c',
                    'highlight': '#f39c12'
                },
                'edge': {
                    'normal': '#95a5a6',
                    'alert': '#e74c3c',
                    'highlight': '#3498db'
                }
            }
        
        # Initialize layer-specific topologies
        self.l2_topology = Layer2Topology(gui_queue, colors)
        self.l3_topology = Layer3Topology(gui_queue, colors)
        
        # Initialize shared data structures
        self.graph = nx.Graph()
        self.device_info = {}
        self.alert_nodes = set()
        self.positions = None
        self.last_update = datetime.now()
        
        # DNS cache
        self.hostname_cache = {}
        self.reverse_dns_cache = {}
        
    def add_device(self, mac_address, ip_address=None, device_type=None, vendor=None, traffic_rate=None):
        """Add or update device in both L2 and L3 topologies"""
        try:
            # Add to L2 topology
            self.l2_topology.add_device(
                mac_address,
                device_type=device_type,
                vendor=vendor,
                traffic_rate=traffic_rate
            )
            
            # Add to L3 topology if IP is available
            if ip_address:
                self.l3_topology.add_device(
                    ip_address,
                    device_type=device_type,
                    hostname=self.get_hostname(ip_address),
                    traffic_rate=traffic_rate
                )
                
                # Store MAC-IP mapping
                if not hasattr(self, 'mac_ip_map'):
                    self.mac_ip_map = {}
                self.mac_ip_map[mac_address] = ip_address
            
            # Also maintain combined graph for compatibility
            hostname = None
            if ip_address:
                try:
                    hostname = self.get_hostname(ip_address)
                except:
                    hostname = ip_address
            
            node_attrs = {
                'type': device_type or 'endpoint',
                'vendor': vendor or 'Unknown Device',
                'ip_addresses': set([ip_address]) if ip_address else set(),
                'hostname': hostname or mac_address,
                'last_seen': datetime.now(),
                'ports': set(),
                'alerts': [],
                'traffic_rate': traffic_rate or 0
            }
            
            if mac_address in self.graph:
                current_attrs = self.graph.nodes[mac_address]
                if ip_address:
                    current_attrs['ip_addresses'].add(ip_address)
                if hostname:
                    current_attrs['hostname'] = hostname
                if device_type:
                    current_attrs['type'] = device_type
                if vendor:
                    current_attrs['vendor'] = vendor
                if traffic_rate is not None:
                    current_attrs['traffic_rate'] = traffic_rate
                current_attrs['last_seen'] = datetime.now()
            else:
                self.graph.add_node(mac_address, **node_attrs)
            
            return True
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding device to topology: {e}"
            })
            return False
    
    def add_connection(self, source_mac, dest_mac, port=None):
        """Add connection between devices in both L2 and L3 topologies"""
        try:
            # Add L2 connection
            self.l2_topology.add_connection(source_mac, dest_mac, port)
            
            # Add L3 connection if both devices have IP addresses
            if hasattr(self, 'mac_ip_map'):
                source_ip = self.mac_ip_map.get(source_mac)
                dest_ip = self.mac_ip_map.get(dest_mac)
                if source_ip and dest_ip:
                    self.l3_topology.add_connection(source_ip, dest_ip)
            
            # Also maintain combined graph for compatibility
            if source_mac not in self.graph:
                self.add_device(source_mac)
            if dest_mac not in self.graph:
                self.add_device(dest_mac)
            
            # Add or update edge
            if self.graph.has_edge(source_mac, dest_mac):
                edge_data = self.graph[source_mac][dest_mac]
                if port:
                    edge_data['ports'].add(port)
            else:
                self.graph.add_edge(source_mac, dest_mac, ports=set([port]) if port else set())
            
            return True
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding connection to topology: {e}"
            })
            return False
    
    def add_alert(self, device_mac, alert_type, message, severity='warning'):
        """Add alert to device in all relevant topologies"""
        try:
            # Add to L2 topology
            self.l2_topology.add_alert(device_mac, alert_type, message, severity)
            
            # Add to L3 topology if device has IP
            if hasattr(self, 'mac_ip_map') and device_mac in self.mac_ip_map:
                device_ip = self.mac_ip_map[device_mac]
                self.l3_topology.add_alert(device_ip, alert_type, message, severity)
            
            # Also maintain combined graph for compatibility
            if device_mac in self.graph:
                self.graph.nodes[device_mac]['alerts'].append({
                    'type': alert_type,
                    'message': message,
                    'severity': severity,
                    'time': datetime.now()
                })
                self.alert_nodes.add(device_mac)
                return True
            return False
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error adding alert to topology: {e}"
            })
            return False
    
    def create_device_label(self, primary_id, vendor=None):
        """Create a readable label for the device"""
        if vendor and vendor.lower() not in ['unknown', 'unknown device']:
            return f"{vendor}\n{primary_id}"
        return primary_id

    def get_hostname(self, ip_address):
        """Get hostname for IP address with caching"""
        try:
            if ip_address in self.hostname_cache:
                return self.hostname_cache[ip_address]
            
            # Try reverse DNS
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                self.hostname_cache[ip_address] = hostname
                return hostname
            except:
                # Try mDNS or NetBIOS
                try:
                    addr = dns.reversename.from_address(ip_address)
                    resolver = dns.resolver.Resolver()
                    resolver.timeout = 1
                    resolver.lifetime = 1
                    answers = resolver.resolve(addr, "PTR")
                    if answers:
                        hostname = str(answers[0]).rstrip('.')
                        self.hostname_cache[ip_address] = hostname
                        return hostname
                except:
                    self.hostname_cache[ip_address] = ip_address
                    return ip_address
        except:
            return ip_address
    
    def update_device_ports(self, mac_address, switch_ip, port_info):
        """Update port information for a device"""
        try:
            if mac_address in self.graph:
                node = self.graph.nodes[mac_address]
                port_data = {
                    'switch_ip': switch_ip,
                    'port_number': port_info.get('port_number'),
                    'port_name': port_info.get('description', ''),
                    'speed': port_info.get('speed', 'unknown'),
                    'status': port_info.get('oper_status', 'unknown')
                }
                node['ports'].add(json.dumps(port_data))
                return True
            return False
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error updating device ports: {e}"
            })
            return False
    
    def get_node_color(self, node):
        """Get node color based on status and alerts"""
        try:
            node_data = self.graph.nodes[node]
            if node in self.alert_nodes:
                max_severity = max((alert['severity'] for alert in node_data['alerts']),
                                key=lambda x: {'info': 0, 'warning': 1, 'critical': 2}[x])
                if max_severity == 'critical':
                    return 'red'
                elif max_severity == 'warning':
                    return 'orange'
                else:
                    return 'yellow'
            elif node_data['type'] == 'switch':
                return 'lightblue'
            else:
                return 'lightgreen'
        except:
            return 'gray'
    
    def get_node_size(self, node):
        """Get node size based on type and importance"""
        try:
            node_data = self.graph.nodes[node]
            if node_data['type'] == 'switch':
                return 2000
            elif node in self.alert_nodes:
                return 1500
            else:
                return 1000
        except:
            return 1000
    
    def get_edge_color(self, edge):
        """Get edge color based on status"""
        try:
            source, target = edge
            if source in self.alert_nodes or target in self.alert_nodes:
                return 'red'
            return 'gray'
        except:
            return 'gray'
    
    def update_layout(self):
        """Update the network layout using ML-enhanced positioning"""
        try:
            if len(self.graph) < 2:
                return

            # Extract features for all nodes
            features_list = []
            nodes_list = list(self.graph.nodes())
            
            for node in nodes_list:
                features = self.get_node_features(node)
                if features is not None:
                    features_list.append(features)
                else:
                    # If features are None, use zeros
                    features_list.append(np.zeros(6))
            
            features_array = np.array(features_list)
            
            # Normalize features
            feature_mean = np.mean(features_array, axis=0)
            feature_std = np.std(features_array, axis=0)
            feature_std[feature_std == 0] = 1  # Avoid division by zero
            normalized_features = (features_array - feature_mean) / feature_std
            
            try:
                # Try UMAP first
                from umap import UMAP
                reducer = UMAP(
                    n_components=2,
                    n_neighbors=min(5, len(nodes_list)-1),
                    min_dist=0.5,
                    metric='euclidean',
                    random_state=42,
                    low_memory=True
                )
                node_positions = reducer.fit_transform(normalized_features)
                self.gui_queue.put({
                    'type': 'status',
                    'data': "Using UMAP for topology layout"
                })
            except ImportError:
                # Fallback to PCA
                from sklearn.decomposition import PCA
                reducer = PCA(n_components=2, random_state=42)
                node_positions = reducer.fit_transform(normalized_features)
                self.gui_queue.put({
                    'type': 'status',
                    'data': "Using PCA for topology layout (UMAP not available)"
                })
            
            # Scale positions to [-1, 1] with padding
            min_pos = node_positions.min(axis=0)
            max_pos = node_positions.max(axis=0)
            scale = (max_pos - min_pos)
            scale[scale == 0] = 1  # Avoid division by zero
            scaled_positions = (node_positions - min_pos) / scale * 1.8 - 0.9
            
            # Update positions with jittering
            for node, pos in zip(nodes_list, scaled_positions):
                jitter = np.random.uniform(-0.05, 0.05, 2)
                self.positions[node] = pos + jitter
            
            # Apply clustering
            try:
                from sklearn.cluster import DBSCAN
                eps = 0.5 if len(nodes_list) < 10 else 0.3
                min_samples = min(3, len(nodes_list) // 4)
                clustering = DBSCAN(
                    eps=eps,
                    min_samples=min_samples,
                    metric='euclidean'
                ).fit(normalized_features)
                self.node_clusters = {
                    node: cluster for node, cluster in zip(nodes_list, clustering.labels_)
                }
            except Exception as e:
                self.gui_queue.put({
                    'type': 'error',
                    'data': f"Clustering error: {e}"
                })
                self.node_clusters = {node: 0 for node in nodes_list}
                
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Layout update error: {e}"
            })
            # Fallback to spring layout
            self.positions = spring_layout(
                self.graph,
                k=1.5,
                iterations=100,
                weight=None,
                scale=1.0
            )

    def draw(self, ax):
        """Draw the network topology"""
        try:
            ax.clear()
            
            # Update layout periodically
            current_time = datetime.now()
            if not hasattr(self, 'last_layout_update') or \
               (current_time - self.last_layout_update).total_seconds() > 5:
                self.positions = spring_layout(self.graph, k=2, iterations=50)
                self.last_layout_update = current_time
            
            # Draw edges with better visibility
            nx.draw_networkx_edges(self.graph, self.positions, ax=ax,
                                 edge_color=[self.get_edge_color(e) for e in self.graph.edges()],
                                 width=1.5, alpha=0.6, style='solid')
            
            # Draw nodes with better sizing and colors
            node_colors = []
            node_sizes = []
            for node in self.graph.nodes():
                node_data = self.graph.nodes[node]
                # Color based on type and status
                if node in self.alert_nodes:
                    node_colors.append('red')
                    node_sizes.append(1000)  # Larger for alert nodes
                elif node_data.get('traffic_rate', 0) > 1000:  # High traffic
                    node_colors.append('orange')
                    node_sizes.append(800)
                else:
                    node_colors.append('lightgreen')
                    node_sizes.append(600)
            
            nx.draw_networkx_nodes(self.graph, self.positions, ax=ax,
                                 node_color=node_colors,
                                 node_size=node_sizes,
                                 alpha=0.8)
            
            # Add improved labels
            labels = {}
            for node in self.graph.nodes():
                node_data = self.graph.nodes[node]
                # Build label with available information
                label_parts = []
                
                # Add vendor if available
                if node_data.get('vendor') and node_data['vendor'].lower() not in ['unknown', 'unknown device']:
                    label_parts.append(node_data['vendor'])
                
                # Add hostname or IP
                if node_data.get('hostname') and node_data['hostname'].lower() not in ['unknown', node]:
                    label_parts.append(node_data['hostname'])
                elif node_data.get('ip_addresses'):
                    label_parts.append(next(iter(node_data['ip_addresses'])))
                
                # Add traffic info if significant
                if node_data.get('traffic_rate', 0) > 100:
                    label_parts.append(f"{node_data['traffic_rate']/1000:.1f}K pps")
                
                # Add alert indicator
                if node in self.alert_nodes:
                    label_parts.append("[ALERT]")
                
                # Combine parts with newlines
                label = "\n".join(label_parts) if label_parts else node[:12]
                labels[node] = label
            
            # Draw labels with better positioning and style
            nx.draw_networkx_labels(self.graph, self.positions, labels, ax=ax,
                                  font_size=8, font_weight='bold',
                                  bbox=dict(facecolor='white', edgecolor='none', alpha=0.7, pad=0.5))
            
            ax.set_title("Network Topology")
            ax.axis('off')
            
            # Set reasonable bounds
            ax.set_xlim(-1.2, 1.2)
            ax.set_ylim(-1.2, 1.2)
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Error drawing topology: {e}"
            })

class PacketAnalyzer:
    """Advanced packet capture and analysis"""
    
    def __init__(self, interface, gui_queue):
        self.interface = interface
        self.gui_queue = gui_queue
        self.running = False
        
        # Initialize MAC vendor lookup
        self.mac_vendor = MACVendorLookup()
        
        # Initialize network topology
        self.topology = NetworkTopology(gui_queue)
        
        # Recent packets storage
        self.recent_packets = deque(maxlen=1000)  # Store last 1000 packets
        self.last_packet_time = None
        
        # Packet statistics
        self.packet_stats = {
            'total': 0,
            'broadcast': 0,
            'multicast': 0,
            'unicast': 0,
            'tcp': 0,
            'udp': 0,
            'icmp': 0,
            'arp': 0,
            'ipv4': 0,
            'ipv6': 0
        }
        
        # Traffic patterns with timestamps
        self.flow_stats = defaultdict(lambda: {
            'packets': 0,
            'bytes': 0,
            'start_time': None,
            'last_seen': None,
            'ports': set(),
            'recent_bytes': deque(maxlen=10)  # Track recent byte counts
        })
        
        # Anomaly detection with adaptive threshold
        self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
        self.training_data = []
        self.is_trained = False
        self.last_training_time = None
        self.training_interval = 60  # Retrain every 60 seconds
        
        # Enhanced port tracking
        self.port_stats = defaultdict(lambda: {
            'packets_in': 0,
            'packets_out': 0,
            'bytes_in': 0,
            'bytes_out': 0,
            'protocols': set(),
            'last_activity': None,
            'burst_detection': deque(maxlen=50)  # Track sudden bursts
        })
        
        # Analysis windows with timestamps
        self.short_window = deque(maxlen=100)  # Last 100 packets
        self.medium_window = deque(maxlen=1000)  # Last 1000 packets
        self.window_stats = {
            'last_update': datetime.now(),
            'rates': deque(maxlen=60)  # Store packet rates for last minute
        }
        self.long_window = deque(maxlen=10000)  # Last 10000 packets
        
        # Device tracking for topology filtering
        self.device_traffic_count = defaultdict(int)
        self.significant_devices = set()
        self.topology_filter = "intelligent"  # Default filter mode
    
    def should_include_mac_in_topology(self, mac_address, vendor):
        """Determine if a MAC address should be included in topology for cleaner visualization"""
        mac = mac_address.lower()
        vendor_lower = vendor.lower() if vendor else ""
        
        # Always exclude broadcast and multicast
        if mac == 'ff:ff:ff:ff:ff:ff':
            return False
        if mac.startswith('01:00:5e'):  # IPv4 multicast
            return False
        if mac.startswith('33:33'):     # IPv6 multicast
            return False
        if mac.startswith('01:80:c2'):  # IEEE 802.1D
            return False
        
        # Exclude virtual/software interfaces
        virtual_indicators = [
            'microsoft', 'vmware', 'virtualbox', 'docker', 'hyper-v', 'virtual',
            'vm', 'vbox', 'qemu', 'parallels', 'xen'
        ]
        if any(indicator in vendor_lower for indicator in virtual_indicators):
            return False
        
        # Check current topology filter setting
        filter_type = getattr(self, 'topology_filter', 'intelligent')
        
        # Infrastructure vendors
        infrastructure_vendors = [
            'cisco', 'hp', 'juniper', 'netgear', 'ubiquiti', 'aruba', 'dell', 
            'huawei', 'zte', 'fortinet', 'palo alto', 'meraki', 'extreme',
            'brocade', 'alcatel', 'ericsson', 'adtran', 'allied', 'enterasys'
        ]
        is_infrastructure = any(vendor_name in vendor_lower for vendor_name in infrastructure_vendors)
        
        if filter_type == "infrastructure_only":
            # Only include infrastructure devices
            return is_infrastructure
        
        elif filter_type == "all_devices":
            # Include all devices (except virtual/multicast already filtered above)
            return True
        
        else:  # "intelligent" filtering (default)
            # Always include known network infrastructure
            if is_infrastructure:
                self.significant_devices.add(mac)
                return True
            
            # Track traffic frequency
            self.device_traffic_count[mac] += 1
            
            # Include devices with significant traffic (more than 10 packets)
            if self.device_traffic_count[mac] >= 10:
                self.significant_devices.add(mac)
                return True
            
            # Include devices that are already marked as significant
            if mac in self.significant_devices:
                return True
            
            # For small networks, be more inclusive (first 5 devices seen)
            if len(self.significant_devices) < 5:
                self.significant_devices.add(mac)
                return True
            
            return False
    
    def classify_device_type(self, vendor):
        """Classify device type based on vendor information"""
        if not vendor:
            return 'host'
        
        vendor_lower = vendor.lower()
        
        # Network infrastructure
        infrastructure_keywords = [
            'cisco', 'juniper', 'aruba', 'extreme', 'brocade', 'alcatel'
        ]
        if any(keyword in vendor_lower for keyword in infrastructure_keywords):
            return 'infrastructure'
        
        # Switches and access points
        switch_keywords = ['hp', 'netgear', 'ubiquiti', 'dell', 'meraki']
        if any(keyword in vendor_lower for keyword in switch_keywords):
            return 'switch'
        
        # Routers and gateways
        router_keywords = ['fortinet', 'palo alto', 'zte', 'huawei']
        if any(keyword in vendor_lower for keyword in router_keywords):
            return 'router'
        
        return 'host'
    
    def apply_topology_filter(self, filter_type):
        """Apply topology filtering based on user selection"""
        self.topology_filter = filter_type
        
        # Clear and rebuild topology based on filter
        if hasattr(self, 'topology') and self.topology:
            if filter_type == "infrastructure_only":
                self.filter_topology_to_infrastructure_only()
            elif filter_type == "intelligent":
                # Reset to intelligent filtering (default)
                self.significant_devices.clear()
                self.device_traffic_count.clear()
            elif filter_type == "all_devices":
                # Disable all filtering
                pass
    
    def filter_topology_to_infrastructure_only(self):
        """Filter topology to show only infrastructure devices"""
        if not hasattr(self, 'topology') or not self.topology:
            return
        
        # Get current nodes
        current_nodes = list(self.topology.l2_topology.graph.nodes())
        
        # Remove non-infrastructure nodes
        nodes_to_remove = []
        for node in current_nodes:
            node_data = self.topology.l2_topology.graph.nodes[node]
            device_type = node_data.get('type', 'host')
            vendor = node_data.get('vendor', '').lower()
            
            # Keep only infrastructure devices
            is_infrastructure = (device_type in ['infrastructure', 'switch', 'router'] or
                               any(infra in vendor for infra in ['cisco', 'hp', 'juniper', 'netgear', 'ubiquiti']))
            
            if not is_infrastructure:
                nodes_to_remove.append(node)
        
        # Remove nodes from topology
        for node in nodes_to_remove:
            if node in self.topology.l2_topology.graph:
                self.topology.l2_topology.graph.remove_node(node)
            if node in self.topology.l2_topology.positions:
                del self.topology.l2_topology.positions[node]
    
    def start_capture(self):
        """Start packet capture with improved performance and better error handling"""
        self.running = True
        self.gui_queue.put({
            'type': 'status',
            'data': f"Attempting packet capture on interface: {self.interface}"
        })
        
        try:
            # Enhanced Windows packet capture setup
            if sys.platform == 'win32':
                self.configure_windows_capture()
            else:
                self.configure_unix_capture()
            
            # Test interface availability first
            if not self.test_interface():
                self.gui_queue.put({
                    'type': 'warning',
                    'data': f"Interface {self.interface} may not be available for capture"
                })
                self.use_basic_monitoring()
                return
            
            # Create simplified capture thread with better error handling
            def capture_packets():
                capture_started = False
                retry_count = 0
                max_retries = 3
                
                while self.running and retry_count < max_retries:
                    try:
                        if not capture_started:
                            self.gui_queue.put({
                                'type': 'status',
                                'data': f"Initializing packet capture on {self.interface}..."
                            })
                        
                        # Use a simpler approach - capture in small batches
                        packets = sniff(
                            iface=self.interface,
                            count=10,  # Process 10 packets at a time
                            timeout=5,  # 5 second timeout
                            store=1,   # Store packets for processing
                            filter="",  # No filter to catch everything
                        )
                        
                        if packets:
                            capture_started = True
                            # Process captured packets
                            for packet in packets:
                                if not self.running:
                                    break
                                self.packet_callback(packet)
                            
                            # Reset retry count on successful capture
                            retry_count = 0
                            
                            if not capture_started:
                                self.gui_queue.put({
                                    'type': 'status',
                                    'data': f"Packet capture active on {self.interface}"
                                })
                                capture_started = True
                        else:
                            # No packets captured, but no error either
                            if not capture_started:
                                self.gui_queue.put({
                                    'type': 'status',
                                    'data': f"Listening for packets on {self.interface}..."
                                })
                                capture_started = True
                        
                    except PermissionError:
                        self.gui_queue.put({
                            'type': 'error',
                            'data': f"Permission denied for packet capture. Please run as administrator."
                        })
                        break
                        
                    except OSError as e:
                        error_msg = str(e).lower()
                        if "no such device" in error_msg:
                            self.gui_queue.put({
                                'type': 'error',
                                'data': f"Network interface '{self.interface}' not found. Try a different interface."
                            })
                        else:
                            retry_count += 1
                            self.gui_queue.put({
                                'type': 'warning',
                                'data': f"Capture error (attempt {retry_count}/{max_retries}): {e}"
                            })
                            if retry_count < max_retries:
                                time.sleep(3)  # Wait before retry
                        break
                        
                    except Exception as e:
                        retry_count += 1
                        self.gui_queue.put({
                            'type': 'warning',
                            'data': f"Unexpected error (attempt {retry_count}/{max_retries}): {e}"
                        })
                        if retry_count < max_retries:
                            time.sleep(3)  # Wait before retry
                        else:
                            break
                
                # If we couldn't establish capture, fall back to basic monitoring
                if not capture_started or retry_count >= max_retries:
                    self.gui_queue.put({
                        'type': 'warning',
                        'data': "Packet capture failed, switching to network statistics monitoring"
                    })
                    self.use_basic_monitoring()
            
            # Start capture in a separate thread
            self.capture_thread = threading.Thread(target=capture_packets, daemon=True)
            self.capture_thread.start()
            
            # Send status update
            self.gui_queue.put({
                'type': 'status',
                'data': "Packet capture thread started"
            })
                     
        except Exception as e:
            # Fallback to using psutil for basic network statistics
            self.gui_queue.put({
                'type': 'warning',
                'data': f"Packet capture failed, using basic statistics mode: {e}"
            })
            self.use_basic_monitoring()
    
    def configure_windows_capture(self):
        """Configure scapy for Windows packet capture"""
        try:
            # Configure scapy for Windows/Npcap
            conf.use_pcap = True
            conf.sniff_promisc = True
            
            # Prefer Npcap over WinPcap
            if hasattr(conf, 'use_npcap'):
                conf.use_npcap = True
            
            # Disable WinTun if available (can cause issues)
            if hasattr(conf, 'wintun'):
                conf.wintun = False
                
            # Set reasonable buffer sizes for Windows
            if hasattr(conf, 'bufsize'):
                conf.bufsize = 65536
                
            self.gui_queue.put({
                'type': 'status',
                'data': "Configured Windows packet capture (Npcap)"
            })
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'warning',
                'data': f"Windows capture configuration warning: {e}"
            })
    
    def configure_unix_capture(self):
        """Configure scapy for Unix-like systems"""
        try:
            conf.use_pcap = True
            conf.use_bpf = True
            conf.sniff_promisc = True
            
            self.gui_queue.put({
                'type': 'status',
                'data': "Configured Unix packet capture"
            })
            
        except Exception as e:
            self.gui_queue.put({
                'type': 'warning',
                'data': f"Unix capture configuration warning: {e}"
            })
    
    def test_interface(self):
        """Test if the interface is available for packet capture"""
        try:
            # Try a quick test capture
            test_packets = sniff(iface=self.interface, count=1, timeout=3, store=1)
            if len(test_packets) >= 0:  # Even 0 packets means interface is accessible
                self.gui_queue.put({
                    'type': 'status',
                    'data': f"Interface {self.interface} is accessible for capture"
                })
                return True
        except Exception as e:
            self.gui_queue.put({
                'type': 'warning',
                'data': f"Interface test failed: {e}"
            })
            return False
        
        return False
    
    def use_basic_monitoring(self):
        """Use basic network monitoring when packet capture is not available"""
        while self.running:
            try:
                stats = psutil.net_io_counters(pernic=True).get(self.interface)
                if stats:
                    # Create a basic packet structure
                    current_time = datetime.now()
                    basic_packet = {
                        'time': current_time,
                        'bytes': stats.bytes_recv + stats.bytes_sent,
                        'packets': stats.packets_recv + stats.packets_sent,
                        'type': 'basic'
                    }
                    
                    # Update packet stats
                    self.update_basic_stats(stats)
                    
                    # Send update to topology
                    self.gui_queue.put({
                        'type': 'topology_update',
                        'data': {
                            'time': current_time,
                            'stats': stats,
                            'basic_packet': basic_packet
                        }
                    })
                    
                    # Add to recent packets
                    self.recent_packets.append(basic_packet)
                    
                    # Send batch updates periodically
                    if len(self.recent_packets) >= 10:
                        self.gui_queue.put({
                            'type': 'packet_batch',
                            'data': {
                                'packets': list(self.recent_packets),
                                'time': current_time
                            }
                        })
                        self.recent_packets.clear()
                
                time.sleep(0.1)  # 100ms sampling rate
                
            except Exception as e:
                self.gui_queue.put({
                    'type': 'error',
                    'data': f"Basic monitoring error: {e}"
                })
                time.sleep(1)
    
    def update_basic_stats(self, stats):
        """Update statistics using basic network counters"""
        try:
            # Update packet statistics
            self.packet_stats['total'] = stats.packets_recv + stats.packets_sent
            
            # Calculate rates
            current_time = datetime.now()
            bytes_total = stats.bytes_recv + stats.bytes_sent
            packet_size = bytes_total / max(1, self.packet_stats['total'])
            
            # Create basic feature set for analysis
            features = {
                'size': packet_size,
                'is_broadcast': False,
                'is_multicast': False,
                'protocol': 0,
                'port_range': 0,
                'flags': 0
            }
            
            # Update windows with basic stats
            packet_data = list(features.values())
            self.short_window.append(packet_data)
            self.medium_window.append(packet_data)
            self.long_window.append(packet_data)
            
            # Perform anomaly detection if possible
            if len(self.long_window) >= 1000 and not self.is_trained:
                self.train_anomaly_detector()
            
            if self.is_trained:
                is_anomaly = self.detect_anomaly(packet_data)
                if is_anomaly:
                    self.report_basic_anomaly(stats)
        
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Basic stats update error: {e}"
            })
    
    def report_basic_anomaly(self, stats):
        """Report anomaly based on basic statistics"""
        anomaly_info = {
            'timestamp': datetime.now().isoformat(),
            'type': 'TRAFFIC_ANOMALY',
            'details': {
                'packets_recv': stats.packets_recv,
                'packets_sent': stats.packets_sent,
                'bytes_recv': stats.bytes_recv,
                'bytes_sent': stats.bytes_sent,
                'errin': stats.errin,
                'errout': stats.errout,
                'dropin': stats.dropin,
                'dropout': stats.dropout
            }
        }
        
        self.gui_queue.put({
            'type': 'alert',
            'data': anomaly_info
        })
    
    def stop_capture(self):
        """Stop packet capture"""
        self.running = False
    
    def packet_callback(self, packet):
        """Process captured packet with improved performance and ML features"""
        try:
            current_time = datetime.now()
            
            # Basic packet info
            self.packet_stats['total'] += 1
            
            # Layer 2 analysis
            if Ether in packet:
                eth = packet[Ether]
                dst_mac = eth.dst.lower()
                src_mac = eth.src.lower()
                
                # Get vendor information
                src_vendor = self.mac_vendor.get_vendor(src_mac)
                dst_vendor = self.mac_vendor.get_vendor(dst_mac) if dst_mac != "ff:ff:ff:ff:ff:ff" else "Broadcast"
                
                # Update topology with device info - FILTERED for cleaner topology
                if self.should_include_mac_in_topology(src_mac, src_vendor):
                    device_type = self.classify_device_type(src_vendor)
                self.topology.add_device(
                    src_mac,
                        device_type=device_type,
                    vendor=src_vendor,
                        traffic_rate=1
                )
                
                if dst_mac != "ff:ff:ff:ff:ff:ff" and self.should_include_mac_in_topology(dst_mac, dst_vendor):
                    device_type = self.classify_device_type(dst_vendor)
                    self.topology.add_device(
                        dst_mac,
                        device_type=device_type,
                        vendor=dst_vendor,
                        traffic_rate=1
                    )
                    # Add connection between significant devices only
                    if (self.should_include_mac_in_topology(src_mac, src_vendor) and 
                        self.should_include_mac_in_topology(dst_mac, dst_vendor)):
                        self.topology.add_connection(src_mac, dst_mac)
                
                # Update packet statistics
                if dst_mac == "ff:ff:ff:ff:ff:ff":
                    self.packet_stats['broadcast'] += 1
                elif dst_mac.startswith("01:00:5e") or dst_mac.startswith("33:33"):
                    self.packet_stats['multicast'] += 1
                else:
                    self.packet_stats['unicast'] += 1
                
                # Store packet for display
                packet_info = {
                    'time': current_time,
                    'src_mac': src_mac,
                    'dst_mac': dst_mac,
                    'src_vendor': src_vendor,
                    'dst_vendor': dst_vendor,
                    'type': 'broadcast' if dst_mac == "ff:ff:ff:ff:ff:ff" else 'unicast',
                    'size': len(packet)
                }
                
                # Add Layer 3 info if available
                if IP in packet:
                    ip = packet[IP]
                    packet_info.update({
                        'src_ip': ip.src,
                        'dst_ip': ip.dst,
                        'protocol': ip.proto
                    })
                    
                    # Update L3 topology
                    self.topology.l3_topology.add_device(
                        ip.src,
                        device_type='host',
                        hostname=self.topology.get_hostname(ip.src)
                    )
                    self.topology.l3_topology.add_device(
                        ip.dst,
                        device_type='host',
                        hostname=self.topology.get_hostname(ip.dst)
                    )
                    self.topology.l3_topology.add_connection(ip.src, ip.dst)
                
                self.recent_packets.append(packet_info)
                
                # Send batch updates
                if len(self.recent_packets) >= 10:
                    self.gui_queue.put({
                        'type': 'packet_batch',
                        'data': {
                            'packets': list(self.recent_packets),
                            'time': current_time
                        }
                    })
                    self.recent_packets.clear()
                    
                # Trigger topology update
                self.gui_queue.put({
                    'type': 'topology_update',
                    'data': packet_info
                })
            
            # Protocol analysis
            if IP in packet:
                self.packet_stats['ipv4'] += 1
                ip = packet[IP]
                flow_key = f"{ip.src}_{ip.dst}"
                
                # Update flow statistics
                if flow_key not in self.flow_stats:
                    self.flow_stats[flow_key]['start_time'] = datetime.now()
                self.flow_stats[flow_key]['packets'] += 1
                self.flow_stats[flow_key]['bytes'] += len(packet)
                self.flow_stats[flow_key]['last_seen'] = datetime.now()
                
                if TCP in packet:
                    self.packet_stats['tcp'] += 1
                    tcp = packet[TCP]
                    self.flow_stats[flow_key]['ports'].add(f"{tcp.sport}_{tcp.dport}")
                elif UDP in packet:
                    self.packet_stats['udp'] += 1
                    udp = packet[UDP]
                    self.flow_stats[flow_key]['ports'].add(f"{udp.sport}_{udp.dport}")
                elif ICMP in packet:
                    self.packet_stats['icmp'] += 1
            
            elif ARP in packet:
                self.packet_stats['arp'] += 1
            
            # Update time windows
            packet_data = self.extract_packet_features(packet)
            self.short_window.append(packet_data)
            self.medium_window.append(packet_data)
            self.long_window.append(packet_data)
            
            # Perform anomaly detection
            if len(self.long_window) >= 1000 and not self.is_trained:
                self.train_anomaly_detector()
            
            if self.is_trained:
                is_anomaly = self.detect_anomaly(packet_data)
                if is_anomaly:
                    self.report_anomaly(packet)
        
        except Exception as e:
            self.gui_queue.put({
                'type': 'error',
                'data': f"Packet analysis error: {e}"
            })
    
    def extract_packet_features(self, packet):
        """Extract relevant features from packet for analysis"""
        features = {
            'size': len(packet),
            'is_broadcast': False,
            'is_multicast': False,
            'protocol': 0,  # 0=other, 1=TCP, 2=UDP, 3=ICMP, 4=ARP
            'port_range': 0,  # 0=other, 1=well-known, 2=registered, 3=dynamic
            'flags': 0
        }
        
        if Ether in packet:
            dst = packet[Ether].dst.lower()
            features['is_broadcast'] = dst == "ff:ff:ff:ff:ff:ff"
            features['is_multicast'] = dst.startswith(("01:00:5e", "33:33"))
        
            if TCP in packet:
                features['protocol'] = 1
                # Convert TCP flags to integer
                try:
                    features['flags'] = int(packet[TCP].flags)
                except:
                    try:
                        features['flags'] = sum(getattr(packet[TCP].flags, flag, 0) * (1 << i)
                                             for i, flag in enumerate(['F', 'S', 'R', 'P', 'A', 'U', 'E', 'C']))
                    except:
                        features['flags'] = 0
                try:
                    features['port_range'] = self.classify_port(packet[TCP].dport)
                except:
                    features['port_range'] = 0
            elif UDP in packet:
                features['protocol'] = 2
                features['port_range'] = self.classify_port(packet[UDP].dport)
        elif ICMP in packet:
            features['protocol'] = 3
        elif ARP in packet:
            features['protocol'] = 4
        
        return list(features.values())
    
    @staticmethod
    def classify_port(port):
        """Classify port number into ranges"""
        if port < 1024:
            return 1  # Well-known
        elif port < 49152:
            return 2  # Registered
        else:
            return 3  # Dynamic
    
    def train_anomaly_detector(self):
        """Train the anomaly detection model"""
        training_data = list(self.long_window)
        if len(training_data) >= 1000:
            self.anomaly_detector.fit(training_data)
            self.is_trained = True
    
    def detect_anomaly(self, packet_data):
        """Detect if a packet is anomalous"""
        if not self.is_trained:
            return False
        
        prediction = self.anomaly_detector.predict([packet_data])[0]
        return prediction == -1  # -1 indicates anomaly
    
    def report_anomaly(self, packet):
        """Report detected anomaly with loop detection"""
        anomaly_info = {
            'timestamp': datetime.now().isoformat(),
            'type': 'TRAFFIC_ANOMALY',
            'details': self.get_packet_details(packet)
        }
        
        # Check if this could be loop-related
        if self.is_potential_loop_traffic(packet):
            anomaly_info['type'] = 'POTENTIAL_LOOP'
            anomaly_info['loop_indicators'] = self.analyze_loop_indicators(packet)
        
        self.gui_queue.put({
            'type': 'alert',
            'data': anomaly_info
        })
    
    def is_potential_loop_traffic(self, packet):
        """Check if packet shows signs of loop traffic"""
        try:
            if not (Ether in packet):
                return False
            
            eth = packet[Ether]
            
            # Check for broadcast storms (common loop indicator)
            if eth.dst.lower() == "ff:ff:ff:ff:ff:ff":
                # Count recent broadcasts from this source
                recent_broadcasts = sum(1 for p in list(self.recent_packets)[-50:] 
                                      if hasattr(p, 'get') and 
                                      p.get('src_mac') == eth.src.lower() and 
                                      p.get('type') == 'broadcast')
                
                if recent_broadcasts > 10:  # More than 10 broadcasts in last 50 packets
                    return True
            
            # Check for duplicate packets (another loop indicator)
            packet_signature = f"{eth.src}_{eth.dst}_{len(packet)}"
            current_time = datetime.now()
            
            # Initialize packet history if not exists
            if not hasattr(self, 'packet_signatures'):
                self.packet_signatures = defaultdict(list)
            
            # Clean old signatures (older than 5 seconds)
            self.packet_signatures[packet_signature] = [
                t for t in self.packet_signatures[packet_signature] 
                if (current_time - t).total_seconds() < 5
            ]
            
            # Add current packet
            self.packet_signatures[packet_signature].append(current_time)
            
            # Check for excessive duplicates
            if len(self.packet_signatures[packet_signature]) > 5:
                return True
            
            # Check for TTL/hop limit patterns indicating loops
            if IP in packet:
                ip = packet[IP]
                if ip.ttl < 10:  # Very low TTL might indicate looping
                    return True
            
            return False
            
        except Exception:
            return False
    
    def analyze_loop_indicators(self, packet):
        """Analyze specific loop indicators in the packet"""
        indicators = []
        
        try:
            if Ether in packet:
                eth = packet[Ether]
                
                # Broadcast analysis
                if eth.dst.lower() == "ff:ff:ff:ff:ff:ff":
                    indicators.append("High frequency broadcast traffic")
                
                # Source analysis
                src_vendor = self.mac_vendor.get_vendor(eth.src)
                if 'switch' in src_vendor.lower() or 'cisco' in src_vendor.lower():
                    indicators.append("Traffic from network infrastructure device")
            
            if IP in packet:
                ip = packet[IP]
                
                # TTL analysis
                if ip.ttl < 10:
                    indicators.append(f"Low TTL value: {ip.ttl} (possible loop)")
                
                # Check for private/local addresses looping
                try:
                    src_addr = ipaddress.ip_address(ip.src)
                    dst_addr = ipaddress.ip_address(ip.dst)
                    
                    if src_addr.is_private and dst_addr.is_private:
                        indicators.append("Private network address loop")
                except:
                    pass
            
            # ARP loop detection
            if ARP in packet:
                arp = packet[ARP]
                if arp.op == 1:  # ARP Request
                    indicators.append("Frequent ARP requests (possible ARP loop)")
        
        except Exception:
            pass
        
        return indicators
    
    def get_packet_details(self, packet):
        """Get detailed packet information"""
        details = {
            'size': len(packet),
            'protocols': []
        }
        
        if Ether in packet:
            details['src_mac'] = packet[Ether].src
            details['dst_mac'] = packet[Ether].dst
        
        if IP in packet:
            details['src_ip'] = packet[IP].src
            details['dst_ip'] = packet[IP].dst
            details['protocols'].append('IP')
            
            if TCP in packet:
                details['protocols'].append('TCP')
                details['src_port'] = packet[TCP].sport
                details['dst_port'] = packet[TCP].dport
                details['tcp_flags'] = packet[TCP].flags
            elif UDP in packet:
                details['protocols'].append('UDP')
                details['src_port'] = packet[UDP].sport
                details['dst_port'] = packet[UDP].dport
            elif ICMP in packet:
                details['protocols'].append('ICMP')
        
        elif ARP in packet:
            details['protocols'].append('ARP')
        
        return details

class AdaptiveThresholdManager:
    """Manages adaptive thresholds for network monitoring"""
    
    def __init__(self, initial_threshold=100):
        self.base_threshold = initial_threshold
        self.current_threshold = initial_threshold
        
        # Historical data storage
        self.short_window = deque(maxlen=60)     # 1 minute window (with 1s samples)
        self.medium_window = deque(maxlen=300)    # 5 minute window
        self.long_window = deque(maxlen=3600)     # 1 hour window
        
        # Baseline statistics
        self.baseline_mean = None
        self.baseline_std = None
        self.baseline_established = False
        
        # Time-of-day patterns
        self.hourly_patterns = defaultdict(list)  # Hour -> [rates]
        self.daily_patterns = defaultdict(list)   # Day of week -> [rates]
        
        # Anomaly detection parameters
        self.z_score_threshold = 3.0  # Standard deviations for anomaly detection
        self.sudden_change_threshold = 2.0  # Factor for sudden rate changes
        
    def update(self, current_rate, timestamp):
        """Update threshold based on new data point"""
        # Add to historical windows
        self.short_window.append((timestamp, current_rate))
        self.medium_window.append((timestamp, current_rate))
        self.long_window.append((timestamp, current_rate))
        
        # Update time-based patterns
        hour = timestamp.hour
        day = timestamp.weekday()
        self.hourly_patterns[hour].append(current_rate)
        self.daily_patterns[day].append(current_rate)
        
        # Calculate adaptive threshold
        self.update_threshold(timestamp)
        
        return self.current_threshold
    
    def update_threshold(self, timestamp):
        """Calculate new adaptive threshold"""
        # Get recent statistics
        short_mean = np.mean([r for _, r in self.short_window]) if self.short_window else 0
        short_std = np.std([r for _, r in self.short_window]) if self.short_window else 0
        
        # Initialize baseline if not established
        if not self.baseline_established and len(self.long_window) >= 3600:
            self.baseline_mean = np.mean([r for _, r in self.long_window])
            self.baseline_std = np.std([r for _, r in self.long_window])
            self.baseline_established = True
        
        # Get time-based expected rates
        hour_rates = self.hourly_patterns[timestamp.hour]
        day_rates = self.daily_patterns[timestamp.weekday()]
        
        hour_mean = np.mean(hour_rates) if hour_rates else 0
        day_mean = np.mean(day_rates) if day_rates else 0
        
        # Calculate adaptive components
        base = self.base_threshold
        recent_factor = max(1.0, (short_mean + 2 * short_std) / base) if short_mean > 0 else 1.0
        
        # Time-based adjustment
        time_factor = 1.0
        if hour_rates and day_rates:
            expected_rate = (hour_mean + day_mean) / 2
            time_factor = max(1.0, expected_rate / base) if expected_rate > 0 else 1.0
        
        # Combine factors with weights
        self.current_threshold = base * max(recent_factor * 0.7 + time_factor * 0.3, 1.0)
        
        # Never go below base threshold
        self.current_threshold = max(self.current_threshold, self.base_threshold)
    
    def is_anomaly(self, current_rate, timestamp):
        """Advanced anomaly detection"""
        if not self.short_window:
            return False, None
        
        alerts = []
        
        # Sudden spike detection
        short_mean = np.mean([r for _, r in self.short_window])
        if current_rate > short_mean * self.sudden_change_threshold:
            alerts.append({
                'type': 'SUDDEN_SPIKE',
                'current': current_rate,
                'average': short_mean,
                'factor': current_rate / short_mean
            })
        
        # Z-score based anomaly detection
        if self.baseline_established:
            z_score = (current_rate - self.baseline_mean) / self.baseline_std if self.baseline_std > 0 else 0
            if abs(z_score) > self.z_score_threshold:
                alerts.append({
                    'type': 'STATISTICAL_ANOMALY',
                    'z_score': z_score,
                    'threshold': self.z_score_threshold
                })
        
        # Time-based anomaly detection
        hour_rates = self.hourly_patterns[timestamp.hour]
        if hour_rates:
            hour_mean = np.mean(hour_rates)
            hour_std = np.std(hour_rates)
            if hour_std > 0 and current_rate > hour_mean + 3 * hour_std:
                alerts.append({
                    'type': 'TIME_PATTERN_ANOMALY',
                    'period': 'hourly',
                    'expected': hour_mean,
                    'actual': current_rate
                })
        
        return len(alerts) > 0, alerts

class NetworkMonitorCore:
    """Enhanced core network monitoring functionality"""
    
    def __init__(self, gui_queue):
        self.gui_queue = gui_queue
        self.running = False
        self.interface = None
        self.base_threshold = 100
        
        # Initialize adaptive threshold manager
        self.threshold_manager = AdaptiveThresholdManager(initial_threshold=self.base_threshold)
        
        # Thread management
        self.monitor_threads = []
        self.packet_analyzer = None
        
        # Enhanced monitoring components
        self.mac_vendor = MACVendorLookup()
        self.snmp_manager = SNMPManager(gui_queue)
        
        # Network topology (shared between components)
        self.topology = NetworkTopology(gui_queue)
        
        # Packet storage
        self.recent_packets = deque(maxlen=1000)  # Store recent packets for display
        
        # Monitoring data
        self.mac_table = defaultdict(list)
        self.arp_cache = {}
        self.broadcast_count = defaultdict(int)
        self.packet_history = deque(maxlen=1000)
        self.alerts = []
        
        # Device tracking with enhanced info
        self.devices = {}  # MAC -> device info
        
        # Statistics
        self.stats = {
            'packets_analyzed': 0,
            'broadcasts_detected': 0,
            'arp_entries': 0,
            'active_sources': 0,
            'uptime': 0,
            'start_time': None,
            'unique_devices': 0,
            'vendor_lookups': 0
        }
        
        # Real-time data for charts
        self.broadcast_rates = deque(maxlen=60)
        self.timestamps = deque(maxlen=60)
    
    def get_network_interfaces(self):
        """Get available network interfaces with enhanced detection"""
        try:
            interfaces = []
            interface_details = {}
            
            if HAS_NETIFACES:
                for interface in netifaces.interfaces():
                    if interface != 'lo' and not interface.startswith('docker'):
                        try:
                            addrs = netifaces.ifaddresses(interface)
                            if netifaces.AF_INET in addrs:
                                # Get IPv4 details
                                ipv4_info = addrs[netifaces.AF_INET][0]
                                ip = ipv4_info.get('addr')
                                netmask = ipv4_info.get('netmask')
                                
                                interfaces.append(interface)
                                interface_details[interface] = {
                                    'ip': ip,
                                    'netmask': netmask,
                                    'network': self.calculate_network(ip, netmask) if ip and netmask else None
                                }
                        except:
                            continue
            else:
                # Use psutil with IP detection
                net_stats = psutil.net_io_counters(pernic=True)
                for interface in net_stats.keys():
                    if (interface != 'lo' and 
                        not interface.startswith('docker') and
                        not interface.startswith('veth') and
                        not interface.startswith('br-')):
                        interfaces.append(interface)
                        interface_details[interface] = {'ip': None, 'netmask': None, 'network': None}
            
            if not interfaces:
                if sys.platform.startswith('win'):
                    interfaces = ['Ethernet', 'Wi-Fi', 'Local Area Connection']
                else:
                    interfaces = ['eth0', 'wlan0', 'en0']
                    
            # Store interface details for network discovery
            self.interface_details = interface_details
            return interfaces
            
        except Exception as e:
            self.send_to_gui('error', f"Error getting interfaces: {e}")
            if sys.platform.startswith('win'):
                return ['Ethernet', 'Wi-Fi']
            else:
                return ['eth0', 'wlan0']
    
    def calculate_network(self, ip, netmask):
        """Calculate network address from IP and netmask"""
        try:
            network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
            return str(network.network_address)
        except:
            return None
    
    def discover_network_devices(self, interface=None):
        """Enhanced network device discovery using multiple methods"""
        discovered_devices = []
        
        try:
            if interface and interface in self.interface_details:
                details = self.interface_details[interface]
                if details.get('ip') and details.get('netmask'):
                    # ARP table discovery
                    arp_devices = self.discover_via_arp()
                    discovered_devices.extend(arp_devices)
                    
                    # Active ping sweep (limited scope)
                    ping_devices = self.discover_via_ping_sweep(details['ip'], details['netmask'])
                    discovered_devices.extend(ping_devices)
                    
                    # Gateway discovery
                    gateway_devices = self.discover_gateways()
                    discovered_devices.extend(gateway_devices)
            
            # Remove duplicates
            unique_devices = {}
            for device in discovered_devices:
                key = device.get('ip') or device.get('mac')
                if key and key not in unique_devices:
                    unique_devices[key] = device
            
            self.send_to_gui('status', f"Discovered {len(unique_devices)} network devices")
            return list(unique_devices.values())
            
        except Exception as e:
            self.send_to_gui('error', f"Network discovery error: {e}")
            return []
    
    def discover_via_arp(self):
        """Discover devices via ARP table"""
        devices = []
        try:
            if sys.platform.startswith('win'):
                # Windows ARP command
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10)
                for line in result.stdout.split('\n'):
                    parts = line.strip().split()
                    if len(parts) >= 2 and '.' in parts[0]:
                        ip = parts[0]
                        mac = parts[1] if len(parts) > 1 else None
                        if mac and '-' in mac:
                            mac = mac.replace('-', ':').lower()
                            devices.append({'ip': ip, 'mac': mac, 'method': 'arp'})
            else:
                # Unix/Linux ARP command
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10)
                for line in result.stdout.split('\n'):
                    # Parse format: hostname (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
                    if '(' in line and ')' in line and 'at' in line:
                        try:
                            ip_part = line.split('(')[1].split(')')[0]
                            mac_part = line.split('at ')[1].split()[0]
                            if ':' in mac_part:
                                devices.append({'ip': ip_part, 'mac': mac_part.lower(), 'method': 'arp'})
                        except:
                            continue
        except Exception as e:
            self.send_to_gui('warning', f"ARP discovery failed: {e}")
        
        return devices
    
    def discover_via_ping_sweep(self, local_ip, netmask, max_hosts=20):
        """Limited ping sweep for device discovery"""
        devices = []
        try:
            network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
            hosts_to_check = list(network.hosts())[:max_hosts]  # Limit to first 20 hosts
            
            def ping_host(ip):
                try:
                    if sys.platform.startswith('win'):
                        result = subprocess.run(['ping', '-n', '1', '-w', '1000', str(ip)], 
                                              capture_output=True, timeout=3)
                    else:
                        result = subprocess.run(['ping', '-c', '1', '-W', '1', str(ip)], 
                                              capture_output=True, timeout=3)
                    
                    if result.returncode == 0:
                        return {'ip': str(ip), 'method': 'ping'}
                except:
                    pass
                return None
            
            # Use threading for faster ping sweep
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                futures = [executor.submit(ping_host, ip) for ip in hosts_to_check]
                for future in concurrent.futures.as_completed(futures, timeout=10):
                    result = future.result()
                    if result:
                        devices.append(result)
                        
        except Exception as e:
            self.send_to_gui('warning', f"Ping sweep failed: {e}")
        
        return devices
    
    def discover_gateways(self):
        """Discover default gateways"""
        devices = []
        try:
            if sys.platform.startswith('win'):
                result = subprocess.run(['route', 'print', '0.0.0.0'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.split('\n'):
                    if '0.0.0.0' in line and 'Gateway' not in line:
                        parts = line.strip().split()
                        if len(parts) >= 3:
                            gateway = parts[2]
                            if '.' in gateway and gateway != '0.0.0.0':
                                devices.append({'ip': gateway, 'method': 'gateway'})
            else:
                result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.split('\n'):
                    if 'default via' in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            gateway = parts[2]
                            devices.append({'ip': gateway, 'method': 'gateway'})
        except Exception as e:
            self.send_to_gui('warning', f"Gateway discovery failed: {e}")
        
        return devices
    
    def periodic_topology_scan(self):
        """Periodically scan for new network devices"""
        while self.running:
            try:
                time.sleep(300)  # Scan every 5 minutes
                if not self.running:
                    break
                    
                self.send_to_gui('status', 'Performing periodic network scan...')
                discovered_devices = self.discover_network_devices(self.interface)
                
                new_devices = 0
                for device in discovered_devices:
                    # Check if device is new
                    ip = device.get('ip')
                    mac = device.get('mac')
                    
                    is_new = False
                    if ip and ip not in [node for node in self.topology.l3_topology.graph.nodes()]:
                        self.topology.l3_topology.add_device(
                            ip,
                            device_type='discovered',
                            discovery_method=device.get('method', 'scan')
                        )
                        is_new = True
                    
                    if mac and mac not in [node for node in self.topology.l2_topology.graph.nodes()]:
                        vendor = self.mac_vendor.get_vendor(mac)
                        self.topology.l2_topology.add_device(
                            mac,
                            device_type='discovered',
                            vendor=vendor,
                            discovery_method=device.get('method', 'scan')
                        )
                        is_new = True
                    
                    if is_new:
                        new_devices += 1
                
                if new_devices > 0:
                    self.send_to_gui('status', f'Discovered {new_devices} new devices on network')
                    # Trigger topology update
                    self.send_to_gui('topology_update', {
                        'type': 'discovery_scan',
                        'new_devices': new_devices
                    })
                        
            except Exception as e:
                self.send_to_gui('warning', f"Periodic scan error: {e}")
                time.sleep(60)  # Wait before retrying
    
    def force_network_scan(self):
        """Force an immediate network scan"""
        try:
            self.send_to_gui('status', 'Performing immediate network scan...')
            discovered_devices = self.discover_network_devices(self.interface)
            
            total_devices = len(discovered_devices)
            self.send_to_gui('status', f'Network scan complete: found {total_devices} devices')
            
            # Update topology with all discovered devices
            for device in discovered_devices:
                if device.get('ip'):
                    self.topology.l3_topology.add_device(
                        device['ip'],
                        device_type='scanned',
                        discovery_method=device.get('method', 'manual_scan')
                    )
                if device.get('mac'):
                    vendor = self.mac_vendor.get_vendor(device['mac'])
                    self.topology.l2_topology.add_device(
                        device['mac'],
                        device_type='scanned',
                        vendor=vendor,
                        discovery_method=device.get('method', 'manual_scan')
                    )
            
            # Trigger topology refresh
            self.send_to_gui('topology_update', {
                'type': 'manual_scan',
                'devices_found': total_devices
            })
            
            return discovered_devices
            
        except Exception as e:
            self.send_to_gui('error', f"Network scan failed: {e}")
            return []
    
    def send_to_gui(self, msg_type, data):
        """Send message to GUI thread"""
        try:
            self.gui_queue.put_nowait({'type': msg_type, 'data': data})
        except queue.Full:
            pass
    
    def get_device_info(self, mac_address):
        """Get comprehensive device information"""
        if mac_address in self.devices:
            return self.devices[mac_address]
        
        # Get vendor information
        vendor = self.mac_vendor.get_vendor(mac_address)
        
        device_info = {
            'mac': mac_address,
            'vendor': vendor,
            'first_seen': datetime.now(),
            'last_seen': datetime.now(),
            'packet_count': 0,
            'ports': set(),
            'ip_addresses': set(),
            'device_type': self.classify_device(vendor, mac_address)
        }
        
        self.devices[mac_address] = device_info
        self.stats['unique_devices'] = len(self.devices)
        self.stats['vendor_lookups'] += 1
        
        return device_info
    
    def classify_device(self, vendor, mac):
        """Classify device type based on vendor and MAC"""
        vendor_lower = vendor.lower()
        
        if any(vm in vendor_lower for vm in ['vmware', 'virtualbox', 'qemu', 'xen', 'parallels', 'hyper-v']):
            return 'Virtual Machine'
        elif 'cisco' in vendor_lower:
            return 'Network Equipment (Cisco)'
        elif any(net in vendor_lower for net in ['netgear', 'linksys', 'tp-link', 'd-link', 'asus']):
            return 'Network Equipment (Consumer)'
        elif any(mobile in vendor_lower for mobile in ['apple', 'samsung', 'lg', 'huawei']):
            return 'Mobile Device'
        elif 'raspberry' in vendor_lower:
            return 'IoT Device (Raspberry Pi)'
        elif any(computer in vendor_lower for computer in ['intel', 'realtek', 'dell', 'hp', 'lenovo']):
            return 'Computer/Server'
        else:
            return 'Unknown Device'
    
    def create_enhanced_alert(self, alert_type, message, severity='warning', **extra_data):
        """Create enhanced alert with device and vendor information"""
        alert = {
            'timestamp': datetime.now().isoformat(),
            'type': alert_type,
            'severity': severity,
            'message': message,
            'interface': self.interface,
            **extra_data
        }
        
        # Add device information if MAC address provided
        if 'mac_address' in extra_data:
            device_info = self.get_device_info(extra_data['mac_address'])
            alert.update({
                'vendor': device_info['vendor'],
                'device_type': device_info['device_type'],
                'device_first_seen': device_info['first_seen'].isoformat(),
                'device_packet_count': device_info['packet_count']
            })
        
        self.alerts.append(alert)
        self.send_to_gui('alert', alert)
        return alert
    
    def monitor_network_stats(self):
        """Monitor network interface statistics"""
        while self.running:
            try:
                stats = psutil.net_io_counters(pernic=True)
                if self.interface in stats:
                    iface_stats = stats[self.interface]
                    self.stats['packets_analyzed'] = iface_stats.packets_recv + iface_stats.packets_sent
                    self.send_to_gui('stats_update', self.stats.copy())
                
                time.sleep(2)
                
            except Exception as e:
                self.send_to_gui('error', f"Network stats error: {e}")
                time.sleep(5)
    
    def monitor_arp_table(self):
        """Enhanced ARP table monitoring with device tracking"""
        while self.running:
            try:
                current_arp = {}
                
                if sys.platform.startswith('win'):
                    result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                else:
                    result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                
                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        try:
                            if sys.platform.startswith('win'):
                                parts = line.strip().split()
                                if len(parts) >= 2 and re.match(r'\d+\.\d+\.\d+\.\d+', parts[0]):
                                    ip = parts[0]
                                    mac = parts[1].replace('-', ':').upper()
                                    current_arp[ip] = mac
                            else:
                                match = re.search(r'\(([\d.]+)\) at ([0-9a-f:]+)', line.lower())
                                if match:
                                    ip, mac = match.groups()
                                    current_arp[ip] = mac.upper()
                        except:
                            continue
                
                # Enhanced ARP change detection
                for ip, mac in current_arp.items():
                    # Update device info
                    device_info = self.get_device_info(mac)
                    device_info['ip_addresses'].add(ip)
                    device_info['last_seen'] = datetime.now()
                    
                    # Check for ARP changes
                    if ip in self.arp_cache and self.arp_cache[ip] != mac:
                        old_device = self.get_device_info(self.arp_cache[ip])
                        self.create_enhanced_alert(
                            'ARP_INSTABILITY',
                            f"ARP change detected: {ip} changed from {old_device['vendor']} ({self.arp_cache[ip]}) to {device_info['vendor']} ({mac})",
                            'warning',
                            ip_address=ip,
                            old_mac=self.arp_cache[ip],
                            new_mac=mac,
                            mac_address=mac,
                            old_vendor=old_device['vendor'],
                            new_vendor=device_info['vendor']
                        )
                
                self.arp_cache = current_arp
                self.stats['arp_entries'] = len(current_arp)
                
                time.sleep(30)
                
            except Exception as e:
                self.send_to_gui('error', f"ARP monitoring error: {e}")
                time.sleep(60)
    
    def monitor_broadcast_traffic(self):
        """Enhanced broadcast traffic monitoring with adaptive thresholds"""
        broadcast_window = deque(maxlen=10)
        sampling_interval = 1  # 1 second sampling
        
        while self.running:
            try:
                current_time = datetime.now()
                stats = psutil.net_io_counters(pernic=True)
                
                if self.interface in stats:
                    iface_stats = stats[self.interface]
                    current_broadcasts = iface_stats.packets_recv
                    
                    if broadcast_window:
                        broadcast_rate = max(0, current_broadcasts - broadcast_window[-1][1]) / sampling_interval
                    else:
                        broadcast_rate = 0
                    
                    broadcast_window.append((current_time, current_broadcasts))
                    
                    # Update adaptive threshold and check for anomalies
                    current_threshold = self.threshold_manager.update(broadcast_rate, current_time)
                    is_anomaly, anomaly_details = self.threshold_manager.is_anomaly(broadcast_rate, current_time)
                    
                    self.broadcast_rates.append(broadcast_rate)
                    self.timestamps.append(current_time)
                    
                    # Enhanced anomaly detection and alerting with source identification
                    if is_anomaly:
                        # Track broadcast rates per device
                        device_broadcast_rates = defaultdict(int)
                        device_last_bytes = {}
                        recent_broadcast_sources = set()
                        
                        # Analyze recent packets for broadcast sources
                        now = datetime.now()
                        recent_window = 5  # Look at last 5 seconds
                        
                        for packet in list(self.packet_analyzer.recent_packets):
                            if not hasattr(packet, 'time'):
                                continue
                                
                            packet_time = datetime.fromtimestamp(float(packet.time))
                            if (now - packet_time).total_seconds() > recent_window:
                                continue
                                
                            if Ether in packet and packet[Ether].dst.lower() == "ff:ff:ff:ff:ff:ff":
                                src_mac = packet[Ether].src.lower()
                                device_broadcast_rates[src_mac] += len(packet)
                                recent_broadcast_sources.add(src_mac)
                        
                        # Get network stats per interface
                        if hasattr(psutil, 'net_if_stats'):
                            net_stats = psutil.net_if_stats()
                            if self.interface in net_stats:
                                interface_speed = net_stats[self.interface].speed
                            else:
                                interface_speed = 1000  # Default to 1 Gbps
                                
                        # Update topology with traffic rates
                        for mac in recent_broadcast_sources:
                            if mac in self.devices:
                                self.topology.add_device(
                                    mac,
                                    device_type='broadcast_source',
                                    vendor=self.devices[mac].get('vendor'),
                                    traffic_rate=device_broadcast_rates[mac]
                                )
                        
                        # Analyze recent traffic for broadcast sources
                        for mac, device_info in self.devices.items():
                            if (current_time - device_info['last_seen']).seconds < 10:  # Focus on very recent activity
                                # Get device's traffic stats
                                if hasattr(device_info, 'last_bytes'):
                                    bytes_delta = device_info.get('total_bytes', 0) - device_info['last_bytes']
                                    if bytes_delta > 0:
                                        device_broadcast_rates[mac] = bytes_delta / 10  # bytes per second
                                device_last_bytes[mac] = device_info.get('total_bytes', 0)
                        
                        # Find the top broadcast sources
                        top_sources = sorted(device_broadcast_rates.items(), 
                                          key=lambda x: x[1], 
                                          reverse=True)
                        
                        # Calculate total traffic
                        total_traffic = sum(rate for _, rate in device_broadcast_rates.items())
                        
                        # Identify significant contributors (>20% of traffic during spike)
                        significant_sources = []
                        for mac, rate in top_sources:
                            if total_traffic > 0:
                                contribution = (rate / total_traffic) * 100
                                if contribution > 20:  # Only include devices contributing >20% during spike
                                    device_info = self.devices.get(mac, {})
                                    vendor = device_info.get('vendor', self.mac_vendor.get_vendor(mac))
                                    significant_sources.append({
                                        'mac': mac,
                                        'vendor': vendor,
                                        'contribution': contribution,
                                        'rate': rate
                                    })
                        
                        # Process each type of anomaly with enhanced source information
                        for anomaly in anomaly_details:
                            alert_type = anomaly['type']
                            if alert_type == 'SUDDEN_SPIKE':
                                if significant_sources:
                                    sources_text = ", ".join(
                                        f"{s['vendor']} ({s['mac']}) - {s['contribution']:.1f}% of traffic"
                                        for s in significant_sources
                                    )
                                    message = (f"Sudden broadcast rate spike: {broadcast_rate:.1f} packets/sec "
                                             f"({anomaly['factor']:.1f}x above average). "
                                             f"Main source(s): {sources_text}")
                                else:
                                    message = (f"Sudden broadcast rate spike: {broadcast_rate:.1f} packets/sec "
                                             f"({anomaly['factor']:.1f}x above average). "
                                             f"No dominant source identified.")
                                
                                self.create_enhanced_alert(
                                    'BROADCAST_SPIKE',
                                    message,
                                    'critical',
                                    broadcast_rate=broadcast_rate,
                                    threshold=current_threshold,
                                    factor=anomaly['factor'],
                                    sources=significant_sources
                                )
                            
                            elif alert_type == 'STATISTICAL_ANOMALY':
                                if significant_sources:
                                    sources_text = ", ".join(
                                        f"{s['vendor']} ({s['mac']}) - {s['contribution']:.1f}% of traffic"
                                        for s in significant_sources
                                    )
                                    message = (f"Statistical anomaly in broadcast traffic: {broadcast_rate:.1f} packets/sec "
                                             f"(z-score: {anomaly['z_score']:.1f}). "
                                             f"Main source(s): {sources_text}")
                                else:
                                    message = (f"Statistical anomaly in broadcast traffic: {broadcast_rate:.1f} packets/sec "
                                             f"(z-score: {anomaly['z_score']:.1f}). "
                                             f"No dominant source identified.")
                                
                                self.create_enhanced_alert(
                                    'BROADCAST_ANOMALY',
                                    message,
                                    'warning',
                                    broadcast_rate=broadcast_rate,
                                    z_score=anomaly['z_score'],
                                    sources=significant_sources
                                )
                            
                            elif alert_type == 'TIME_PATTERN_ANOMALY':
                                if significant_sources:
                                    sources_text = ", ".join(
                                        f"{s['vendor']} ({s['mac']}) - {s['contribution']:.1f}% of traffic"
                                        for s in significant_sources
                                    )
                                    message = (f"Unusual broadcast pattern: {broadcast_rate:.1f} packets/sec "
                                             f"(Expected: {anomaly['expected']:.1f}). "
                                             f"Main source(s): {sources_text}")
                                else:
                                    message = (f"Unusual broadcast pattern: {broadcast_rate:.1f} packets/sec "
                                             f"(Expected: {anomaly['expected']:.1f}). "
                                             f"No dominant source identified.")
                                
                                self.create_enhanced_alert(
                                    'BROADCAST_PATTERN_ANOMALY',
                                    message,
                                    'warning',
                                    broadcast_rate=broadcast_rate,
                                    expected_rate=anomaly['expected'],
                                    sources=significant_sources
                                )
                        
                        # Update device stats
                        for mac, bytes_total in device_last_bytes.items():
                            if mac in self.devices:
                                self.devices[mac]['last_bytes'] = bytes_total
                    
                    # Update statistics
                    self.stats['broadcasts_detected'] = len([r for r in self.broadcast_rates if r > current_threshold])
                    self.stats['active_sources'] = min(max(1, broadcast_rate // 10), 20)
                    self.stats['current_threshold'] = current_threshold
                    
                    # Enhanced chart data
                    chart_data = {
                        'timestamps': list(self.timestamps),
                        'rates': list(self.broadcast_rates),
                        'threshold': current_threshold,
                        'baseline_mean': self.threshold_manager.baseline_mean,
                        'baseline_std': self.threshold_manager.baseline_std
                    }
                    self.send_to_gui('chart_data', chart_data)
                
                time.sleep(sampling_interval)
                
            except Exception as e:
                self.send_to_gui('error', f"Broadcast monitoring error: {e}")
                time.sleep(10)
    
    def start_monitoring(self, interface, initial_threshold=100, enable_snmp=False):
        """Start enhanced network monitoring with adaptive thresholds"""
        try:
            # Stop any existing monitoring first
            if self.running:
                self.stop_monitoring()
                # Wait a bit for threads to clean up
                time.sleep(1)
            
            self.interface = interface
            
            # Reset adaptive threshold manager with initial threshold
            self.threshold_manager = AdaptiveThresholdManager(initial_threshold=initial_threshold)
            
            # Clear previous data
            self.alerts.clear()
            self.devices.clear()
            self.broadcast_rates.clear()
            self.timestamps.clear()
            self.mac_table.clear()
            self.arp_cache.clear()
            
            # Reset statistics
            self.stats = {
                'packets_analyzed': 0,
                'broadcasts_detected': 0,
                'arp_entries': 0,
                'active_sources': 0,
                'uptime': 0,
                'start_time': datetime.now(),
                'unique_devices': 0,
                'vendor_lookups': 0
            }
            
            # Now set running flag
            self.running = True
            
            # Clear and initialize thread list
            self.monitor_threads = []
            
            # Initialize packet analyzer with shared topology
            if self.packet_analyzer is not None:
                try:
                    self.packet_analyzer.stop_capture()
                except:
                    pass
            self.packet_analyzer = PacketAnalyzer(self.interface, self.gui_queue)
            self.packet_analyzer.topology = self.topology  # Share the topology instance
            
            # Create monitoring threads
            self.monitor_threads = [
                threading.Thread(target=self.monitor_network_stats, daemon=True),
                threading.Thread(target=self.monitor_arp_table, daemon=True),
                threading.Thread(target=self.monitor_broadcast_traffic, daemon=True),
                threading.Thread(target=self.update_uptime, daemon=True),
                threading.Thread(target=self.periodic_topology_scan, daemon=True)
            ]
            
            # Start packet analyzer in a separate thread
            if self.packet_analyzer:
                capture_thread = threading.Thread(target=self.packet_analyzer.start_capture, daemon=True)
                capture_thread.start()
                self.monitor_threads.append(capture_thread)
            
            # Start SNMP monitoring if enabled and available
            if enable_snmp and HAS_SNMP and self.snmp_manager.switches:
                try:
                    snmp_thread = self.snmp_manager.start_monitoring()
                    self.monitor_threads.append(snmp_thread)
                    self.send_to_gui('status', 'Network and SNMP monitoring started')
                except Exception as e:
                    self.send_to_gui('error', f"SNMP monitoring failed to start: {e}")
                    self.send_to_gui('status', 'Network monitoring started (SNMP disabled)')
            else:
                self.send_to_gui('status', 'Network monitoring started')
            
            # Start all threads
            for thread in self.monitor_threads:
                if thread and not thread.is_alive():
                    thread.start()
            
            return True
            
        except Exception as e:
            self.running = False
            self.send_to_gui('error', f"Failed to start monitoring: {e}")
            return False
    
    def update_uptime(self):
        """Update monitoring uptime"""
        while self.running:
            if self.stats['start_time']:
                uptime = datetime.now() - self.stats['start_time']
                self.stats['uptime'] = int(uptime.total_seconds())
            time.sleep(1)
    
    def stop_monitoring(self):
        """Stop all monitoring and clean up threads"""
        if not self.running:
            return
        
        # Set flag to stop all monitoring loops
        self.running = False
        
        try:
            # Stop packet analyzer
            if self.packet_analyzer is not None:
                try:
                    self.packet_analyzer.stop_capture()
                except:
                    pass
                self.packet_analyzer = None
            
            # Stop SNMP monitoring
            if hasattr(self, 'snmp_manager'):
                try:
                    self.snmp_manager.stop_monitoring()
                except:
                    pass
            
            # Wait for all threads to finish (with timeout)
            if self.monitor_threads:
                for thread in self.monitor_threads:
                    if thread and thread.is_alive():
                        try:
                            thread.join(timeout=0.5)  # Short timeout for responsiveness
                        except:
                            pass
                
                # Clear thread list
                self.monitor_threads = []
            
            # Reset monitoring state
            self.broadcast_rates.clear()
            self.timestamps.clear()
            
            # Reset statistics
            self.stats = {
                'packets_analyzed': 0,
                'broadcasts_detected': 0,
                'arp_entries': 0,
                'active_sources': 0,
                'uptime': 0,
                'start_time': None,
                'unique_devices': 0,
                'vendor_lookups': 0
            }
            
            # Clear other monitoring data
            self.devices.clear()
            self.mac_table.clear()
            self.arp_cache.clear()
            
            self.send_to_gui('status', 'Monitoring stopped')
            
        except Exception as e:
            self.send_to_gui('error', f"Error during monitoring shutdown: {e}")
        finally:
            # Ensure everything is reset even if there was an error
            self.running = False
            self.monitor_threads = []
            self.packet_analyzer = None
    
    def export_alerts(self, filename):
        """Export enhanced alerts to JSON file"""
        try:
            # Convert datetime objects to ISO format for JSON serialization
            exportable_alerts = []
            for alert in self.alerts:
                exportable_alert = alert.copy()
                for key, value in exportable_alert.items():
                    if isinstance(value, (set, list)):
                        exportable_alert[key] = list(value)
                exportable_alerts.append(exportable_alert)
            
            export_data = {
                'export_timestamp': datetime.now().isoformat(),
                'monitoring_interface': self.interface,
                'total_alerts': len(self.alerts),
                'unique_devices': len(self.devices),
                'alerts': exportable_alerts,
                'device_summary': [
                    {
                        'mac': mac,
                        'vendor': info['vendor'],
                        'device_type': info['device_type'],
                        'first_seen': info['first_seen'].isoformat(),
                        'last_seen': info['last_seen'].isoformat(),
                        'packet_count': info['packet_count'],
                        'ip_addresses': list(info['ip_addresses'])
                    }
                    for mac, info in self.devices.items()
                ]
            }
            
            with open(filename, 'w') as f:
                json.dump(export_data, f, indent=2)
            return True
        except Exception as e:
            self.send_to_gui('error', f"Export failed: {e}")
            return False


class SNMPConfigDialog:
    """SNMP configuration dialog"""
    
    def __init__(self, parent, snmp_manager):
        self.parent = parent
        self.snmp_manager = snmp_manager
        self.result = None
        
        self.dialog = tk.Toplevel(parent)
        self.dialog.title("SNMP Switch Configuration")
        self.dialog.geometry("500x400")
        self.dialog.transient(parent)
        self.dialog.grab_set()
        
        self.create_widgets()
        
        # Center the dialog
        self.dialog.update_idletasks()
        x = (self.dialog.winfo_screenwidth() // 2) - (self.dialog.winfo_width() // 2)
        y = (self.dialog.winfo_screenheight() // 2) - (self.dialog.winfo_height() // 2)
        self.dialog.geometry(f"+{x}+{y}")
    
    def create_widgets(self):
        """Create SNMP configuration widgets"""
        main_frame = ttk.Frame(self.dialog, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        ttk.Label(main_frame, text="SNMP Switch Configuration", 
                 font=('Arial', 12, 'bold')).pack(pady=(0, 10))
        
        # Add switch frame
        add_frame = ttk.LabelFrame(main_frame, text="Add Switch", padding="5")
        add_frame.pack(fill=tk.X, pady=(0, 10))
        
        # IP Address
        ttk.Label(add_frame, text="IP Address:").grid(row=0, column=0, sticky=tk.W, padx=(0, 5))
        self.ip_var = tk.StringVar()
        ttk.Entry(add_frame, textvariable=self.ip_var, width=20).grid(row=0, column=1, columnspan=2, sticky=tk.W+tk.E, padx=(0, 10))
        
        # SNMP Version
        ttk.Label(add_frame, text="Version:").grid(row=1, column=0, sticky=tk.W, padx=(0, 5), pady=(5, 0))
        self.version_var = tk.IntVar(value=2)
        version_frame = ttk.Frame(add_frame)
        version_frame.grid(row=1, column=1, columnspan=2, sticky=tk.W, pady=(5, 0))
        ttk.Radiobutton(version_frame, text="v1", variable=self.version_var, value=1, command=self.on_version_change).pack(side=tk.LEFT)
        ttk.Radiobutton(version_frame, text="v2c", variable=self.version_var, value=2, command=self.on_version_change).pack(side=tk.LEFT, padx=(10, 0))
        ttk.Radiobutton(version_frame, text="v3", variable=self.version_var, value=3, command=self.on_version_change).pack(side=tk.LEFT, padx=(10, 0))
        
        # Authentication frame (dynamic based on version)
        self.auth_frame = ttk.LabelFrame(add_frame, text="Authentication", padding="5")
        self.auth_frame.grid(row=2, column=0, columnspan=3, sticky=tk.W+tk.E, pady=(10, 0))
        
        # Community String (v1/v2c)
        self.community_label = ttk.Label(self.auth_frame, text="Community:")
        self.community_var = tk.StringVar(value="public")
        self.community_entry = ttk.Entry(self.auth_frame, textvariable=self.community_var, width=20)
        
        # SNMP v3 Authentication
        self.username_label = ttk.Label(self.auth_frame, text="Username:")
        self.username_var = tk.StringVar()
        self.username_entry = ttk.Entry(self.auth_frame, textvariable=self.username_var, width=20)
        
        self.auth_protocol_label = ttk.Label(self.auth_frame, text="Auth Protocol:")
        self.auth_protocol_var = tk.StringVar(value="MD5")
        self.auth_protocol_combo = ttk.Combobox(self.auth_frame, textvariable=self.auth_protocol_var, 
                                               values=["None", "MD5", "SHA"], state="readonly", width=10)
        
        self.auth_password_label = ttk.Label(self.auth_frame, text="Auth Password:")
        self.auth_password_var = tk.StringVar()
        self.auth_password_entry = ttk.Entry(self.auth_frame, textvariable=self.auth_password_var, show="*", width=20)
        
        self.priv_protocol_label = ttk.Label(self.auth_frame, text="Priv Protocol:")
        self.priv_protocol_var = tk.StringVar(value="DES")
        self.priv_protocol_combo = ttk.Combobox(self.auth_frame, textvariable=self.priv_protocol_var, 
                                               values=["None", "DES", "AES"], state="readonly", width=10)
        
        self.priv_password_label = ttk.Label(self.auth_frame, text="Priv Password:")
        self.priv_password_var = tk.StringVar()
        self.priv_password_entry = ttk.Entry(self.auth_frame, textvariable=self.priv_password_var, show="*", width=20)
        
        # Initialize with v2c layout
        self.on_version_change()
        
        # Add button
        ttk.Button(add_frame, text="Add Switch", command=self.add_switch).grid(row=3, column=2, pady=(10, 0), sticky=tk.E)
        
        # Switch list
        list_frame = ttk.LabelFrame(main_frame, text="Configured Switches", padding="5")
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        # Treeview for switches
        columns = ('IP', 'Auth', 'Version', 'Status', 'Ports')
        self.switch_tree = ttk.Treeview(list_frame, columns=columns, show='headings', height=8)
        
        self.switch_tree.heading('IP', text='IP Address')
        self.switch_tree.heading('Auth', text='Authentication')
        self.switch_tree.heading('Version', text='Version')
        self.switch_tree.heading('Status', text='Status')
        self.switch_tree.heading('Ports', text='Ports')
        
        self.switch_tree.column('IP', width=120)
        self.switch_tree.column('Auth', width=100)
        self.switch_tree.column('Version', width=60)
        self.switch_tree.column('Status', width=80)
        self.switch_tree.column('Ports', width=60)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.switch_tree.yview)
        self.switch_tree.configure(yscrollcommand=scrollbar.set)
        
        self.switch_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))
        
        ttk.Button(button_frame, text="Remove Selected", 
                  command=self.remove_switch).pack(side=tk.LEFT, padx=(0, 5))
        ttk.Button(button_frame, text="Test Connection", 
                  command=self.test_connection).pack(side=tk.LEFT, padx=(0, 5))
        ttk.Button(button_frame, text="Close", 
                  command=self.dialog.destroy).pack(side=tk.RIGHT)
        
        # Load existing switches
        self.refresh_switch_list()
    
    def on_version_change(self):
        """Handle SNMP version change - show appropriate authentication fields"""
        # Clear existing widgets
        for widget in self.auth_frame.winfo_children():
            widget.grid_forget()
        
        version = self.version_var.get()
        
        if version in [1, 2]:  # SNMP v1/v2c
            self.community_label.grid(row=0, column=0, sticky=tk.W, padx=(0, 5))
            self.community_entry.grid(row=0, column=1, sticky=tk.W, padx=(0, 10))
            
        elif version == 3:  # SNMP v3
            # Username
            self.username_label.grid(row=0, column=0, sticky=tk.W, padx=(0, 5))
            self.username_entry.grid(row=0, column=1, sticky=tk.W, padx=(0, 10))
            
            # Auth Protocol
            self.auth_protocol_label.grid(row=1, column=0, sticky=tk.W, padx=(0, 5), pady=(5, 0))
            self.auth_protocol_combo.grid(row=1, column=1, sticky=tk.W, padx=(0, 10), pady=(5, 0))
            
            # Auth Password
            self.auth_password_label.grid(row=1, column=2, sticky=tk.W, padx=(10, 5), pady=(5, 0))
            self.auth_password_entry.grid(row=1, column=3, sticky=tk.W, padx=(0, 10), pady=(5, 0))
            
            # Privacy Protocol
            self.priv_protocol_label.grid(row=2, column=0, sticky=tk.W, padx=(0, 5), pady=(5, 0))
            self.priv_protocol_combo.grid(row=2, column=1, sticky=tk.W, padx=(0, 10), pady=(5, 0))
            
            # Privacy Password
            self.priv_password_label.grid(row=2, column=2, sticky=tk.W, padx=(10, 5), pady=(5, 0))
            self.priv_password_entry.grid(row=2, column=3, sticky=tk.W, padx=(0, 10), pady=(5, 0))
    
    def add_switch(self):
        """Add a switch to the configuration with enhanced authentication support"""
        ip = self.ip_var.get().strip()
        version = self.version_var.get()
        
        if not ip:
            messagebox.showerror("Error", "Please enter an IP address")
            return
        
        # Validate IP address
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            messagebox.showerror("Error", "Invalid IP address format")
            return
        
        # Validate authentication based on version
        auth_data = {}
        
        if version in [1, 2]:  # SNMP v1/v2c
            community = self.community_var.get().strip()
            if not community:
                messagebox.showerror("Error", "Please enter a community string")
                return
            auth_data['community'] = community
            
        elif version == 3:  # SNMP v3
            username = self.username_var.get().strip()
            if not username:
                messagebox.showerror("Error", "Please enter a username for SNMP v3")
                return
            
            auth_data['username'] = username
            auth_data['auth_protocol'] = self.auth_protocol_var.get()
            auth_data['auth_password'] = self.auth_password_var.get()
            auth_data['priv_protocol'] = self.priv_protocol_var.get()
            auth_data['priv_password'] = self.priv_password_var.get()
            
            # Validate authentication requirements
            if auth_data['auth_protocol'] != 'None' and not auth_data['auth_password']:
                messagebox.showerror("Error", "Authentication password required when auth protocol is not 'None'")
                return
            
            if auth_data['priv_protocol'] != 'None' and not auth_data['priv_password']:
                messagebox.showerror("Error", "Privacy password required when privacy protocol is not 'None'")
                return
        
        # Add switch with enhanced authentication
        self.snmp_manager.add_switch_enhanced(ip, version, auth_data)
        self.refresh_switch_list()
        
        # Clear fields
        self.ip_var.set("")
        if version in [1, 2]:
            self.community_var.set("public")
        else:
            self.username_var.set("")
            self.auth_password_var.set("")
            self.priv_password_var.set("")
        self.version_var.set(2)
        self.on_version_change()
    
    def remove_switch(self):
        """Remove selected switch"""
        selection = self.switch_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a switch to remove")
            return
        
        item = selection[0]
        index = self.switch_tree.index(item)
        
        if messagebox.askyesno("Confirm", "Remove selected switch?"):
            self.snmp_manager.remove_switch(index)
            self.refresh_switch_list()
    
    def test_connection(self):
        """Test SNMP connection to selected switch"""
        selection = self.switch_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a switch to test")
            return
        
        if not HAS_SNMP:
            messagebox.showerror("Error", "pysnmp library not installed")
            return
        
        item = selection[0]
        index = self.switch_tree.index(item)
        switch_config = self.snmp_manager.switches[index]
        
        try:
            # Test basic connectivity
            result = self.snmp_manager.get_switch_info(switch_config)
            if result:
                messagebox.showinfo("Success", f"Connection successful!\n"
                                  f"Device: {switch_config.get('sys_descr', 'Unknown')}\n"
                                  f"Name: {switch_config.get('sys_name', 'Unknown')}")
            else:
                error = switch_config.get('error', 'Unknown error')
                messagebox.showerror("Connection Failed", f"Could not connect to switch:\n{error}")
        except Exception as e:
            messagebox.showerror("Error", f"Connection test failed:\n{str(e)}")
        
        self.refresh_switch_list()
    
    def refresh_switch_list(self):
        """Refresh the switch list display with enhanced information"""
        # Clear existing items
        for item in self.switch_tree.get_children():
            self.switch_tree.delete(item)
        
        # Add switches
        for switch_config in self.snmp_manager.switches:
            # Determine authentication type
            version = switch_config['version']
            if version == 3:
                auth_data = switch_config.get('auth_data', {})
                auth_type = f"{auth_data.get('username', 'user')}"
                if auth_data.get('auth_protocol') and auth_data['auth_protocol'] != 'None':
                    auth_type += f" ({auth_data['auth_protocol']})"
            else:
                community = switch_config.get('community', 'public')
                auth_type = f"Community: {community}"
            
            # Count physical ports (filtered)
            port_count = len(switch_config.get('ports', {}))
            port_display = str(port_count) if port_count > 0 else "N/A"
            
            self.switch_tree.insert('', 'end', values=(
                switch_config['ip'],
                auth_type,
                f"v{version}",
                switch_config.get('status', 'unknown'),
                port_display
            ))


class NetworkMonitorGUI:
    """Enhanced GUI for network monitoring with SNMP support"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Network Loop Monitor Pro - Enhanced")
        self.root.geometry("1400x900")
        self.root.configure(bg='#f0f0f0')
        
        # Configure style
        self.style = ttk.Style()
        self.style.theme_use('clam')
        
        # Colors
        self.colors = {
            'primary': '#2563eb',
            'success': '#16a34a',
            'warning': '#d97706',
            'danger': '#dc2626',
            'secondary': '#6b7280',
            'light': '#f8fafc',
            'dark': '#1e293b'
        }
        
        # Message queue for thread communication
        self.message_queue = queue.Queue()
        
        # Initialize enhanced monitoring core
        self.monitor_core = NetworkMonitorCore(self.message_queue)
        
        # Monitoring state
        self.is_monitoring = False
        self.snmp_enabled = False
        
        # Create enhanced GUI
        self.create_widgets()
        self.setup_chart()
        
        # Start message processing
        self.process_messages()
        
        # Load network interfaces
        self.load_interfaces()
        
        # Check for optional libraries
        self.check_dependencies()
    
    def check_dependencies(self):
        """Check for optional dependencies and show status"""
        status_messages = []
        
        if not HAS_MAC_LOOKUP:
            status_messages.append("WARNING: mac_vendor_lookup not installed - vendor information limited")
        
        if not HAS_SNMP:
            status_messages.append("WARNING: pysnmp not installed - SNMP monitoring disabled")
        
        if not HAS_NETIFACES:
            status_messages.append("WARNING: netifaces not installed - using psutil fallback")
        
        if status_messages:
            self.dependency_status = "\n".join(status_messages)
        else:
            self.dependency_status = "All optional dependencies available"
    
    def create_widgets(self):
        """Create enhanced GUI widgets"""
        
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=2)
        main_frame.rowconfigure(1, weight=1)
        
        # Title and status
        self.create_header(main_frame)
        
        # Left panel - Controls and Stats (wider for SNMP info)
        left_panel = ttk.Frame(main_frame, width=400)
        left_panel.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=(0, 10))
        left_panel.grid_propagate(False)
        
        # Control panels
        self.create_control_panel(left_panel)
        self.create_snmp_panel(left_panel)
        self.create_loop_detection_panel(left_panel)
        self.create_stats_panel(left_panel)
        self.create_device_panel(left_panel)
        
        # Right panel - Chart and Alerts
        right_panel = ttk.Frame(main_frame)
        right_panel.grid(row=1, column=1, sticky=(tk.W, tk.E, tk.N, tk.S))
        right_panel.columnconfigure(0, weight=1)
        right_panel.rowconfigure(1, weight=1)
        
        # Chart and alerts
        self.create_chart_panel(right_panel)
        self.create_alerts_panel(right_panel)
    
    def create_header(self, parent):
        """Create enhanced header"""
        header_frame = ttk.Frame(parent)
        header_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        # Title with enhanced info
        title_text = " Network Loop Monitor Pro - Enhanced Edition"
        ttk.Label(header_frame, text=title_text, 
                 font=('Arial', 16, 'bold')).pack(side=tk.LEFT)
        
        # Status indicators
        status_frame = ttk.Frame(header_frame)
        status_frame.pack(side=tk.RIGHT)
        
        self.status_label = ttk.Label(status_frame, text="● Stopped", 
                                     foreground='red', font=('Arial', 10, 'bold'))
        self.status_label.pack(side=tk.TOP)
        
        self.snmp_status_label = ttk.Label(status_frame, text="SNMP: Disabled", 
                                          foreground='gray', font=('Arial', 8))
        self.snmp_status_label.pack(side=tk.TOP)
    
    def create_control_panel(self, parent):
        """Create enhanced control panel"""
        control_frame = ttk.LabelFrame(parent, text="Network Monitoring", padding="10")
        control_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Interface selection
        ttk.Label(control_frame, text="Network Interface:").pack(anchor=tk.W)
        self.interface_var = tk.StringVar()
        self.interface_combo = ttk.Combobox(control_frame, textvariable=self.interface_var,
                                           state="readonly", width=35)
        self.interface_combo.pack(fill=tk.X, pady=(2, 10))
        
        # Adaptive Threshold Information
        threshold_info_frame = ttk.LabelFrame(control_frame, text="Adaptive Threshold", padding="5")
        threshold_info_frame.pack(fill=tk.X, pady=(2, 10))
        
        # Current Threshold Display
        current_frame = ttk.Frame(threshold_info_frame)
        current_frame.pack(fill=tk.X, pady=2)
        ttk.Label(current_frame, text="Current Threshold:").pack(side=tk.LEFT)
        self.current_threshold_label = ttk.Label(current_frame, text="N/A", 
                                               font=('Arial', 9, 'bold'),
                                               foreground=self.colors['primary'])
        self.current_threshold_label.pack(side=tk.RIGHT)
        
        # Baseline Information
        baseline_frame = ttk.Frame(threshold_info_frame)
        baseline_frame.pack(fill=tk.X, pady=2)
        ttk.Label(baseline_frame, text="Network Baseline:").pack(side=tk.LEFT)
        self.baseline_label = ttk.Label(baseline_frame, text="Establishing...", 
                                      font=('Arial', 9))
        self.baseline_label.pack(side=tk.RIGHT)
        
        # Time-based Pattern Info
        pattern_frame = ttk.Frame(threshold_info_frame)
        pattern_frame.pack(fill=tk.X, pady=2)
        ttk.Label(pattern_frame, text="Pattern Status:").pack(side=tk.LEFT)
        self.pattern_label = ttk.Label(pattern_frame, text="Learning...", 
                                     font=('Arial', 9))
        self.pattern_label.pack(side=tk.RIGHT)
        
        # Enhanced monitoring options
        options_frame = ttk.Frame(control_frame)
        options_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.snmp_enabled_var = tk.BooleanVar()
        self.snmp_check = ttk.Checkbutton(options_frame, text="Enable SNMP Monitoring",
                                         variable=self.snmp_enabled_var,
                                         state="disabled" if not HAS_SNMP else "normal")
        self.snmp_check.pack(anchor=tk.W)
        
        # Topology filtering option
        self.topology_filter_var = tk.StringVar(value="intelligent")
        filter_frame = ttk.Frame(options_frame)
        filter_frame.pack(fill=tk.X, pady=(5, 0))
        ttk.Label(filter_frame, text="Topology View:").pack(side=tk.LEFT)
        filter_combo = ttk.Combobox(filter_frame, textvariable=self.topology_filter_var,
                                   values=["intelligent", "infrastructure_only", "all_devices"],
                                   state="readonly", width=15)
        filter_combo.pack(side=tk.RIGHT)
        
        # Bind filter change to update topology
        filter_combo.bind('<<ComboboxSelected>>', self.on_topology_filter_change)
        
        # Control buttons
        button_frame = ttk.Frame(control_frame)
        button_frame.pack(fill=tk.X)
        
        self.start_button = ttk.Button(button_frame, text="▶ Start Monitoring",
                                      command=self.toggle_monitoring)
        self.start_button.pack(side=tk.LEFT, padx=(0, 5))
        
        self.scan_button = ttk.Button(button_frame, text=" Network Scan",
                                     command=self.force_network_scan)
        self.scan_button.pack(side=tk.LEFT, padx=(0, 5))
        
        self.export_button = ttk.Button(button_frame, text="📤 Export",
                                       command=self.export_alerts)
        self.export_button.pack(side=tk.LEFT)
    
    def create_snmp_panel(self, parent):
        """Create SNMP configuration panel"""
        snmp_frame = ttk.LabelFrame(parent, text="SNMP Switch Monitoring", padding="10")
        snmp_frame.pack(fill=tk.X, pady=(0, 10))
        
        if not HAS_SNMP:
            ttk.Label(snmp_frame, text="WARNING: pysnmp not installed", 
                     foreground='red').pack(anchor=tk.W)
            ttk.Label(snmp_frame, text="Install with: pip install pysnmp", 
                     font=('Arial', 8)).pack(anchor=tk.W)
        else:
            # SNMP status
            self.snmp_info_label = ttk.Label(snmp_frame, text="No switches configured")
            self.snmp_info_label.pack(anchor=tk.W)
            
            # SNMP buttons
            snmp_button_frame = ttk.Frame(snmp_frame)
            snmp_button_frame.pack(fill=tk.X, pady=(5, 0))
            
            ttk.Button(snmp_button_frame, text="Configure Switches",
                      command=self.open_snmp_config).pack(side=tk.LEFT, padx=(0, 5))
            
            ttk.Button(snmp_button_frame, text="View Switch Status",
                      command=self.show_switch_status).pack(side=tk.LEFT)
    
    def create_loop_detection_panel(self, parent):
        """Create loop detection status panel"""
        loop_frame = ttk.LabelFrame(parent, text=" Loop Detection Status", padding="10")
        loop_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Loop risk summary
        risk_frame = ttk.Frame(loop_frame)
        risk_frame.pack(fill=tk.X, pady=(0, 5))
        
        ttk.Label(risk_frame, text="Overall Risk Level:", font=('Arial', 9)).pack(side=tk.LEFT)
        self.loop_risk_label = ttk.Label(risk_frame, text="Analyzing...", 
                                        font=('Arial', 9, 'bold'),
                                        foreground=self.colors['primary'])
        self.loop_risk_label.pack(side=tk.RIGHT)
        
        # High-risk devices counter
        devices_frame = ttk.Frame(loop_frame)
        devices_frame.pack(fill=tk.X, pady=2)
        
        ttk.Label(devices_frame, text="High-Risk Devices:", font=('Arial', 9)).pack(side=tk.LEFT)
        self.high_risk_devices_label = ttk.Label(devices_frame, text="0", 
                                               font=('Arial', 9, 'bold'),
                                               foreground=self.colors['danger'])
        self.high_risk_devices_label.pack(side=tk.RIGHT)
        
        # Potential loops detected
        loops_frame = ttk.Frame(loop_frame)
        loops_frame.pack(fill=tk.X, pady=2)
        
        ttk.Label(loops_frame, text="Potential Loops:", font=('Arial', 9)).pack(side=tk.LEFT)
        self.potential_loops_label = ttk.Label(loops_frame, text="0", 
                                             font=('Arial', 9, 'bold'),
                                             foreground=self.colors['warning'])
        self.potential_loops_label.pack(side=tk.RIGHT)
        
        # Last loop detection update
        update_frame = ttk.Frame(loop_frame)
        update_frame.pack(fill=tk.X, pady=2)
        
        ttk.Label(update_frame, text="Last Update:", font=('Arial', 9)).pack(side=tk.LEFT)
        self.loop_update_label = ttk.Label(update_frame, text="Never", 
                                         font=('Arial', 8))
        self.loop_update_label.pack(side=tk.RIGHT)
        
        # Action buttons
        button_frame = ttk.Frame(loop_frame)
        button_frame.pack(fill=tk.X, pady=(5, 0))
        
        ttk.Button(button_frame, text=" Detailed Analysis",
                  command=self.show_loop_analysis, 
                  width=20).pack(fill=tk.X, pady=(0, 2))
        
        ttk.Button(button_frame, text="⚡ Force Scan",
                  command=self.force_loop_scan, 
                  width=20).pack(fill=tk.X)
    
    def create_stats_panel(self, parent):
        """Create enhanced statistics panel"""
        stats_frame = ttk.LabelFrame(parent, text="Enhanced Statistics", padding="10")
        stats_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Statistics labels
        self.stats_labels = {}
        stats_items = [
            ("Uptime", "uptime"),
            ("Packets Analyzed", "packets_analyzed"),
            ("Broadcasts Detected", "broadcasts_detected"),
            ("ARP Entries", "arp_entries"),
            ("Unique Devices", "unique_devices"),
            ("Vendor Lookups", "vendor_lookups")
        ]
        
        for label_text, key in stats_items:
            frame = ttk.Frame(stats_frame)
            frame.pack(fill=tk.X, pady=1)
            
            ttk.Label(frame, text=f"{label_text}:", font=('Arial', 9)).pack(side=tk.LEFT)
            self.stats_labels[key] = ttk.Label(frame, text="0", 
                                              font=('Arial', 9, 'bold'),
                                              foreground=self.colors['primary'])
            self.stats_labels[key].pack(side=tk.RIGHT)
    
    def create_device_panel(self, parent):
        """Create device information panel"""
        device_frame = ttk.LabelFrame(parent, text="Recent Devices", padding="5")
        device_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Device list
        columns = ('Vendor', 'Type', 'MAC')
        self.device_tree = ttk.Treeview(device_frame, columns=columns, show='headings', height=6)
        
        self.device_tree.heading('Vendor', text='Vendor')
        self.device_tree.heading('Type', text='Type')
        self.device_tree.heading('MAC', text='MAC Address')
        
        self.device_tree.column('Vendor', width=120)
        self.device_tree.column('Type', width=100)
        self.device_tree.column('MAC', width=130)
        
        # Scrollbar for devices
        device_scrollbar = ttk.Scrollbar(device_frame, orient=tk.VERTICAL, 
                                        command=self.device_tree.yview)
        self.device_tree.configure(yscrollcommand=device_scrollbar.set)
        
        self.device_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        device_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    def create_chart_panel(self, parent):
        """Create chart panel with network visualization"""
        # Create notebook for multiple views
        self.view_notebook = ttk.Notebook(parent)
        self.view_notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        # Traffic Analysis Tab
        traffic_frame = ttk.Frame(self.view_notebook)
        self.view_notebook.add(traffic_frame, text="Traffic Analysis")
        
        chart_frame = ttk.LabelFrame(traffic_frame, text="Broadcast Traffic Analysis", padding="5")
        chart_frame.pack(fill=tk.BOTH, expand=True)
        self.chart_frame = chart_frame
        
        # Layer 2 Topology Tab
        l2_frame = ttk.Frame(self.view_notebook)
        self.view_notebook.add(l2_frame, text="Layer 2 Topology")
        
        self.l2_frame = ttk.LabelFrame(l2_frame, text="Layer 2 Network Map", padding="5")
        self.l2_frame.pack(fill=tk.BOTH, expand=True)
        
        # Initialize L2 topology visualization
        self.l2_fig = Figure(figsize=(8, 6), dpi=100)
        self.l2_ax = self.l2_fig.add_subplot(111)
        self.l2_canvas = FigureCanvasTkAgg(self.l2_fig, self.l2_frame)
        self.l2_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
        
        # Layer 3 Topology Tab
        l3_frame = ttk.Frame(self.view_notebook)
        self.view_notebook.add(l3_frame, text="Layer 3 Topology")
        
        self.l3_frame = ttk.LabelFrame(l3_frame, text="Layer 3 Network Map", padding="5")
        self.l3_frame.pack(fill=tk.BOTH, expand=True)
        
        # Initialize L3 topology visualization
        self.l3_fig = Figure(figsize=(8, 6), dpi=100)
        self.l3_ax = self.l3_fig.add_subplot(111)
        self.l3_canvas = FigureCanvasTkAgg(self.l3_fig, self.l3_frame)
        self.l3_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
        
        # Live Packet Capture Tab with layer-specific views
        capture_frame = ttk.Frame(self.view_notebook)
        self.view_notebook.add(capture_frame, text="Live Capture")
        
        # Create notebook for packet views
        self.packet_notebook = ttk.Notebook(capture_frame)
        self.packet_notebook.pack(fill=tk.BOTH, expand=True)
        
        # Layer 2 packet view
        l2_packet_frame = ttk.Frame(self.packet_notebook)
        self.packet_notebook.add(l2_packet_frame, text="Layer 2 Traffic")
        
        l2_list_frame = ttk.LabelFrame(l2_packet_frame, text="Layer 2 Packets", padding="5")
        l2_list_frame.pack(fill=tk.BOTH, expand=True)
        
        # L2 packet treeview
        l2_columns = ('Time', 'Source MAC', 'Dest MAC', 'Type', 'Length', 'Info')
        self.l2_packet_tree = ttk.Treeview(l2_list_frame, columns=l2_columns, show='headings', height=10)
        
        for col in l2_columns:
            self.l2_packet_tree.heading(col, text=col)
            if col in ('Time', 'Length', 'Type'):
                self.l2_packet_tree.column(col, width=100)
            else:
                self.l2_packet_tree.column(col, width=150)
        
        # Add L2 scrollbar
        l2_scroll = ttk.Scrollbar(l2_list_frame, orient=tk.VERTICAL, command=self.l2_packet_tree.yview)
        self.l2_packet_tree.configure(yscrollcommand=l2_scroll.set)
        self.l2_packet_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        l2_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Layer 3 packet view
        l3_packet_frame = ttk.Frame(self.packet_notebook)
        self.packet_notebook.add(l3_packet_frame, text="Layer 3 Traffic")
        
        l3_list_frame = ttk.LabelFrame(l3_packet_frame, text="Layer 3 Packets", padding="5")
        l3_list_frame.pack(fill=tk.BOTH, expand=True)
        
        # L3 packet treeview
        l3_columns = ('Time', 'Source IP', 'Dest IP', 'Protocol', 'Length', 'Info')
        self.l3_packet_tree = ttk.Treeview(l3_list_frame, columns=l3_columns, show='headings', height=10)
        
        for col in l3_columns:
            self.l3_packet_tree.heading(col, text=col)
            if col in ('Time', 'Length'):
                self.l3_packet_tree.column(col, width=100)
            elif col in ('Protocol'):
                self.l3_packet_tree.column(col, width=80)
            else:
                self.l3_packet_tree.column(col, width=150)
        
        # Add L3 scrollbar
        l3_scroll = ttk.Scrollbar(l3_list_frame, orient=tk.VERTICAL, command=self.l3_packet_tree.yview)
        self.l3_packet_tree.configure(yscrollcommand=l3_scroll.set)
        self.l3_packet_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        l3_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # All traffic view
        all_packet_frame = ttk.Frame(self.packet_notebook)
        self.packet_notebook.add(all_packet_frame, text="All Traffic")
        
        all_list_frame = ttk.LabelFrame(all_packet_frame, text="All Network Traffic", padding="5")
        all_list_frame.pack(fill=tk.BOTH, expand=True)
        
        # All traffic treeview
        all_columns = ('Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info')
        self.packet_tree = ttk.Treeview(all_list_frame, columns=all_columns, show='headings', height=10)
        
        for col in all_columns:
            self.packet_tree.heading(col, text=col)
            if col in ('Time', 'Length'):
                self.packet_tree.column(col, width=100)
            elif col in ('Protocol'):
                self.packet_tree.column(col, width=80)
            else:
                self.packet_tree.column(col, width=150)
        
        # Add all traffic scrollbar
        all_scroll = ttk.Scrollbar(all_list_frame, orient=tk.VERTICAL, command=self.packet_tree.yview)
        self.packet_tree.configure(yscrollcommand=all_scroll.set)
        self.packet_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        all_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Packet details
        details_frame = ttk.LabelFrame(capture_frame, text="Packet Details", padding="5")
        details_frame.pack(fill=tk.BOTH, expand=True)
        
        self.packet_details = scrolledtext.ScrolledText(details_frame, wrap=tk.WORD, height=10)
        self.packet_details.pack(fill=tk.BOTH, expand=True)
        
        # Bind selection event
        self.packet_tree.bind('<<TreeviewSelect>>', self.on_packet_selected)
    
    def create_alerts_panel(self, parent):
        """Create enhanced alerts panel"""
        alerts_frame = ttk.LabelFrame(parent, text="Enhanced Alerts", padding="5")
        alerts_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        alerts_frame.columnconfigure(0, weight=1)
        alerts_frame.rowconfigure(0, weight=1)
        
        # Enhanced alerts treeview
        columns = ('Time', 'Type', 'Severity', 'Vendor', 'Message')
        self.alerts_tree = ttk.Treeview(alerts_frame, columns=columns, show='headings', height=10)
        
        # Configure columns
        self.alerts_tree.heading('Time', text='Time')
        self.alerts_tree.heading('Type', text='Type')
        self.alerts_tree.heading('Severity', text='Severity')
        self.alerts_tree.heading('Vendor', text='Vendor')
        self.alerts_tree.heading('Message', text='Message')
        
        self.alerts_tree.column('Time', width=80)
        self.alerts_tree.column('Type', width=120)
        self.alerts_tree.column('Severity', width=70)
        self.alerts_tree.column('Vendor', width=100)
        self.alerts_tree.column('Message', width=400)
        
        # Scrollbar for alerts
        alerts_scrollbar = ttk.Scrollbar(alerts_frame, orient=tk.VERTICAL, 
                                        command=self.alerts_tree.yview)
        self.alerts_tree.configure(yscrollcommand=alerts_scrollbar.set)
        
        self.alerts_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        alerts_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        # Alert management buttons
        alert_button_frame = ttk.Frame(alerts_frame)
        alert_button_frame.grid(row=1, column=0, columnspan=2, pady=(5, 0))
        
        ttk.Button(alert_button_frame, text="Clear Alerts", 
                  command=self.clear_alerts).pack(side=tk.LEFT, padx=(0, 5))
        ttk.Button(alert_button_frame, text="Alert Details", 
                  command=self.show_alert_details).pack(side=tk.LEFT)
    
    def setup_chart(self):
        """Setup matplotlib chart"""
        self.fig = Figure(figsize=(10, 4), dpi=100, facecolor='white')
        self.ax = self.fig.add_subplot(111)
        
        # Initial empty plot
        self.ax.plot([], [], 'b-', linewidth=2)
        self.ax.set_title('Network Traffic Analysis')
        self.ax.set_xlabel('Time')
        self.ax.set_ylabel('Packets/sec')
        self.ax.grid(True, alpha=0.3)
        
        # Embed chart in tkinter
        self.chart_canvas = FigureCanvasTkAgg(self.fig, self.chart_frame)
        self.chart_canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
    
    def load_interfaces(self):
        """Load available network interfaces"""
        interfaces = self.monitor_core.get_network_interfaces()
        self.interface_combo['values'] = interfaces
        if interfaces:
            self.interface_combo.current(0)
    
    def open_snmp_config(self):
        """Open SNMP configuration dialog"""
        if not HAS_SNMP:
            messagebox.showerror("Error", "pysnmp library not installed.\nInstall with: pip install pysnmp")
            return
        
        SNMPConfigDialog(self.root, self.monitor_core.snmp_manager)
        self.update_snmp_status()
    
    def show_switch_status(self):
        """Show detailed switch status"""
        if not self.monitor_core.snmp_manager.switches:
            messagebox.showinfo("Info", "No switches configured")
            return
        
        # Create status window
        status_window = tk.Toplevel(self.root)
        status_window.title("Switch Status")
        status_window.geometry("800x600")
        
        # Status text widget
        status_text = scrolledtext.ScrolledText(status_window, wrap=tk.WORD)
        status_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Generate status report
        for i, switch in enumerate(self.monitor_core.snmp_manager.switches):
            status_text.insert(tk.END, f"Switch {i+1}: {switch['ip']}\n")
            status_text.insert(tk.END, f"  Status: {switch.get('status', 'unknown')}\n")
            status_text.insert(tk.END, f"  Description: {switch.get('sys_descr', 'N/A')}\n")
            status_text.insert(tk.END, f"  Name: {switch.get('sys_name', 'N/A')}\n")
            
            if 'ports' in switch:
                status_text.insert(tk.END, f"  Ports: {len(switch['ports'])}\n")
            
            if 'mac_table' in switch:
                status_text.insert(tk.END, f"  MAC Entries: {len(switch['mac_table'])}\n")
            
            if 'last_update' in switch and switch['last_update']:
                status_text.insert(tk.END, f"  Last Update: {switch['last_update']}\n")
            
            status_text.insert(tk.END, "\n" + "-"*50 + "\n")
        
        status_text.config(state=tk.DISABLED)
    
    def show_loop_analysis(self):
        """Show detailed loop analysis window"""
        # Create analysis window
        analysis_window = tk.Toplevel(self.root)
        analysis_window.title("Loop Detection Analysis")
        analysis_window.geometry("900x700")
        
        # Create notebook for different analysis views
        notebook = ttk.Notebook(analysis_window)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Device Risk Analysis Tab
        risk_frame = ttk.Frame(notebook)
        notebook.add(risk_frame, text="Device Risk Analysis")
        
        # Risk analysis treeview
        risk_columns = ('Device', 'Vendor', 'Risk Score', 'Risk Level', 'Indicators')
        risk_tree = ttk.Treeview(risk_frame, columns=risk_columns, show='headings', height=15)
        
        for col in risk_columns:
            risk_tree.heading(col, text=col)
            if col == 'Risk Score':
                risk_tree.column(col, width=80)
            elif col == 'Risk Level':
                risk_tree.column(col, width=80)
            elif col == 'Indicators':
                risk_tree.column(col, width=300)
            else:
                risk_tree.column(col, width=120)
        
        # Populate device risk data
        if hasattr(self.monitor_core, 'topology') and self.monitor_core.topology:
            for topology in [self.monitor_core.topology.l2_topology, self.monitor_core.topology.l3_topology]:
                for node in topology.graph.nodes():
                    node_data = topology.graph.nodes[node]
                    risk_score = topology.calculate_loop_risk(node)
                    
                    if risk_score > 0.7:
                        risk_level = "HIGH"
                        risk_color = 'critical'
                    elif risk_score > 0.4:
                        risk_level = "MEDIUM"
                        risk_color = 'warning'
                    elif risk_score > 0.1:
                        risk_level = "LOW"
                        risk_color = 'info'
                    else:
                        risk_level = "MINIMAL"
                        risk_color = 'normal'
                    
                    vendor = node_data.get('vendor', 'Unknown')
                    display_node = node[:17] + "..." if len(node) > 20 else node
                    
                    # Create indicators summary
                    indicators = []
                    if risk_score > 0.5:
                        indicators.append("High connectivity")
                    if topology.graph.degree(node) > 3:
                        indicators.append("Multiple connections")
                    
                    item = risk_tree.insert('', 'end', values=(
                        display_node,
                        vendor,
                        f"{risk_score:.3f}",
                        risk_level,
                        ", ".join(indicators) if indicators else "None detected"
                    ))
                    
                    # Color code by risk level
                    risk_tree.set(item, 'Risk Level', risk_level)
        
        # Add scrollbar
        risk_scrollbar = ttk.Scrollbar(risk_frame, orient=tk.VERTICAL, command=risk_tree.yview)
        risk_tree.configure(yscrollcommand=risk_scrollbar.set)
        risk_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        risk_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Topology Analysis Tab
        topo_frame = ttk.Frame(notebook)
        notebook.add(topo_frame, text="Topology Analysis")
        
        topo_text = scrolledtext.ScrolledText(topo_frame, wrap=tk.WORD)
        topo_text.pack(fill=tk.BOTH, expand=True)
        
        # Generate topology analysis
        topo_text.insert(tk.END, "Network Topology Loop Analysis\n")
        topo_text.insert(tk.END, "="*50 + "\n\n")
        
        if hasattr(self.monitor_core, 'topology') and self.monitor_core.topology:
            # Pass SNMP manager for enhanced loop-port correlation
            snmp_manager = getattr(self.monitor_core, 'snmp_manager', None)
            l2_loops = self.monitor_core.topology.l2_topology.detect_potential_loops(snmp_manager)
            l3_loops = self.monitor_core.topology.l3_topology.detect_potential_loops(snmp_manager)
            
            topo_text.insert(tk.END, f"Layer 2 Analysis:\n")
            topo_text.insert(tk.END, f"Potential loops detected: {len(l2_loops)}\n\n")
            
            for i, loop in enumerate(l2_loops):
                topo_text.insert(tk.END, f"Loop {i+1}: {loop['type']}\n")
                topo_text.insert(tk.END, f"  Risk Level: {loop['risk_level']}\n")
                topo_text.insert(tk.END, f"  Description: {loop['description']}\n")
                if 'nodes' in loop:
                    topo_text.insert(tk.END, f"  Involved Nodes: {', '.join(loop['nodes'])}\n")
                
                # Display SNMP port correlation if available
                if 'switch_ports' in loop and loop['switch_ports']:
                    topo_text.insert(tk.END, f"   SNMP Port Analysis:\n")
                    for port_info in loop['switch_ports']:
                        topo_text.insert(tk.END, f"    Switch: {port_info['switch_ip']} ({port_info.get('switch_name', 'Unknown')})\n")
                        topo_text.insert(tk.END, f"    Involved Ports: {[p['port'] for p in port_info['involved_ports']]}\n")
                        topo_text.insert(tk.END, f"    Recommendation: {port_info['recommendation']}\n")
                
                topo_text.insert(tk.END, "\n")
            
            topo_text.insert(tk.END, f"Layer 3 Analysis:\n")
            topo_text.insert(tk.END, f"Potential loops detected: {len(l3_loops)}\n\n")
            
            for i, loop in enumerate(l3_loops):
                topo_text.insert(tk.END, f"Loop {i+1}: {loop['type']}\n")
                topo_text.insert(tk.END, f"  Risk Level: {loop['risk_level']}\n")
                topo_text.insert(tk.END, f"  Description: {loop['description']}\n")
                if 'nodes' in loop:
                    topo_text.insert(tk.END, f"  Involved Nodes: {', '.join(loop['nodes'])}\n")
                
                # Display SNMP port correlation if available
                if 'switch_ports' in loop and loop['switch_ports']:
                    topo_text.insert(tk.END, f"   SNMP Port Analysis:\n")
                    for port_info in loop['switch_ports']:
                        topo_text.insert(tk.END, f"    Switch: {port_info['switch_ip']} ({port_info.get('switch_name', 'Unknown')})\n")
                        topo_text.insert(tk.END, f"    Involved Ports: {[p['port'] for p in port_info['involved_ports']]}\n")
                        topo_text.insert(tk.END, f"    Recommendation: {port_info['recommendation']}\n")
                
                topo_text.insert(tk.END, "\n")
        
        topo_text.config(state=tk.DISABLED)
    
    def force_loop_scan(self):
        """Force an immediate loop detection scan"""
        if not self.is_monitoring:
            messagebox.showwarning("Warning", "Monitoring must be active to perform loop scan")
            return
        
        try:
            # Force topology update
            if hasattr(self.monitor_core, 'topology') and self.monitor_core.topology:
                # Pass SNMP manager for enhanced loop-port correlation
                snmp_manager = getattr(self.monitor_core, 'snmp_manager', None)
                l2_loops = self.monitor_core.topology.l2_topology.detect_potential_loops(snmp_manager)
                l3_loops = self.monitor_core.topology.l3_topology.detect_potential_loops(snmp_manager)
                
                total_loops = len(l2_loops) + len(l3_loops)
                high_risk_count = sum(1 for loop in l2_loops + l3_loops if loop['risk_level'] == 'high')
                
                # Update loop detection panel
                self.update_loop_detection_display(total_loops, high_risk_count)
                
                # Show results
                if total_loops > 0:
                    messagebox.showinfo("Loop Scan Results", 
                                      f"Scan complete!\n"
                                      f"Total potential loops: {total_loops}\n"
                                      f"High-risk loops: {high_risk_count}\n\n"
                                      f"See 'Detailed Analysis' for more information.")
                else:
                    messagebox.showinfo("Loop Scan Results", 
                                      "Scan complete! No potential loops detected.")
            else:
                messagebox.showwarning("Warning", "Network topology not available")
                
        except Exception as e:
            messagebox.showerror("Error", f"Loop scan failed: {e}")
    
    def force_network_scan(self):
        """Force an immediate network device discovery scan"""
        try:
            # Show scanning progress
            self.scan_button.config(text=" Scanning...", state="disabled")
            self.root.update()
            
            if hasattr(self.monitor_core, 'force_network_scan'):
                # Call the network monitoring core's scan method
                discovered_devices = self.monitor_core.force_network_scan()
                
                if discovered_devices:
                    device_summary = {}
                    for device in discovered_devices:
                        method = device.get('method', 'unknown')
                        device_summary[method] = device_summary.get(method, 0) + 1
                    
                    summary_text = "\n".join([f"{method.title()}: {count} devices" 
                                            for method, count in device_summary.items()])
                    
                    messagebox.showinfo("Network Scan Results", 
                                      f"Scan complete!\n"
                                      f"Total devices found: {len(discovered_devices)}\n\n"
                                      f"Discovery methods:\n{summary_text}\n\n"
                                      f"Check topology views for updated device map.")
                else:
                    messagebox.showinfo("Network Scan Results", 
                                      "Scan complete, but no new devices were discovered.\n"
                                      "This could mean:\n"
                                      "• No active devices on the network\n"
                                      "• Firewall blocking discovery\n"
                                      "• Network segmentation\n"
                                      "• All devices already known")
            else:
                # Monitoring not started yet
                messagebox.showwarning("Warning", 
                                     "Network monitoring must be started first.\n"
                                     "Please select an interface and start monitoring.")
                
        except Exception as e:
            messagebox.showerror("Error", f"Network scan failed: {e}")
        finally:
            # Restore button state
            self.scan_button.config(text=" Network Scan", state="normal")
    
    def on_topology_filter_change(self, event=None):
        """Handle topology filter change"""
        try:
            filter_type = self.topology_filter_var.get()
            
            # Apply filter to packet analyzer if monitoring is active
            if hasattr(self, 'monitor_core') and self.monitor_core and hasattr(self.monitor_core, 'packet_analyzer'):
                packet_analyzer = self.monitor_core.packet_analyzer
                if packet_analyzer:
                    packet_analyzer.apply_topology_filter(filter_type)
            
            # Trigger topology refresh
            if hasattr(self, 'monitor_core') and self.monitor_core and hasattr(self.monitor_core, 'topology'):
                self.update_topology_views()
            
            # Show status message
            filter_messages = {
                "intelligent": "Topology filter: Intelligent (infrastructure + active devices)",
                "infrastructure_only": "Topology filter: Infrastructure only (switches, routers)",
                "all_devices": "Topology filter: All devices (may be cluttered)"
            }
            
            if filter_type in filter_messages:
                # Add status message to queue
                if hasattr(self, 'message_queue'):
                    self.message_queue.put({
                        'type': 'status',
                        'data': filter_messages[filter_type]
                    })
        except Exception as e:
            print(f"Error changing topology filter: {e}")
    
    def update_loop_detection_display(self, total_loops, high_risk_count):
        """Update the loop detection panel display"""
        try:
            # Update loop risk level
            if high_risk_count > 0:
                self.loop_risk_label.config(text="HIGH", foreground=self.colors['danger'])
            elif total_loops > 0:
                self.loop_risk_label.config(text="MEDIUM", foreground=self.colors['warning'])
            else:
                self.loop_risk_label.config(text="LOW", foreground=self.colors['success'])
            
            # Update counters
            self.high_risk_devices_label.config(text=str(high_risk_count))
            self.potential_loops_label.config(text=str(total_loops))
            
            # Update timestamp
            self.loop_update_label.config(text=datetime.now().strftime("%H:%M:%S"))
            
        except Exception as e:
            self.show_error(f"Error updating loop detection display: {e}")
    
    def update_snmp_status(self):
        """Update SNMP status display"""
        if HAS_SNMP:
            switch_count = len(self.monitor_core.snmp_manager.switches)
            if switch_count > 0:
                self.snmp_info_label.config(text=f"{switch_count} switch(es) configured")
                self.snmp_status_label.config(text="SNMP: Ready", foreground="blue")
            else:
                self.snmp_info_label.config(text="No switches configured")
                self.snmp_status_label.config(text="SNMP: No switches", foreground="gray")
    
    def toggle_monitoring(self):
        """Start or stop enhanced monitoring with adaptive thresholds"""
        try:
            if not self.is_monitoring:
                interface = self.interface_var.get()
                enable_snmp = self.snmp_enabled_var.get()
                
                if not interface:
                    messagebox.showerror("Error", "Please select a network interface")
                    return
                
                if enable_snmp and not self.monitor_core.snmp_manager.switches:
                    if not messagebox.askyesno("Warning", "SNMP enabled but no switches configured.\nContinue without SNMP?"):
                        return
                    enable_snmp = False
                
                # Force stop any existing monitoring first
                try:
                    self.monitor_core.stop_monitoring()
                except Exception:
                    pass  # Ignore errors during forced stop
                
                # Start monitoring
                try:
                    self.monitor_core.start_monitoring(interface, enable_snmp=enable_snmp)
                    self.is_monitoring = True
                    self.start_button.config(text="⏸ Stop Monitoring")
                    self.status_label.config(text="● Running", foreground="green")
                    
                    # Update threshold display
                    self.current_threshold_label.config(text="Initializing...")
                    self.baseline_label.config(text="Learning...")
                    self.pattern_label.config(text="Analyzing...")
                    
                    if enable_snmp:
                        self.snmp_status_label.config(text="SNMP: Active", foreground="green")
                    
                    # Disable controls during monitoring
                    self.interface_combo.config(state="disabled")
                    self.snmp_check.config(state="disabled")
                    
                except Exception as e:
                    self.is_monitoring = False
                    self.monitor_core.stop_monitoring()  # Ensure cleanup on error
                    self.reset_monitoring_ui()
                    messagebox.showerror("Error", f"Failed to start monitoring: {e}")
            else:
                # Stop monitoring
                self.monitor_core.stop_monitoring()
                self.is_monitoring = False
                self.reset_monitoring_ui()
                
        except Exception as e:
            # Handle any unexpected errors
            self.is_monitoring = False
            try:
                self.monitor_core.stop_monitoring()
            except Exception:
                pass  # Ignore errors during emergency stop
            self.reset_monitoring_ui()
            messagebox.showerror("Error", f"An unexpected error occurred: {e}")
    
    def reset_monitoring_ui(self):
        """Reset all UI elements to their stopped state"""
        self.start_button.config(text="▶ Start Monitoring")
        self.status_label.config(text="● Stopped", foreground="red")
        self.snmp_status_label.config(text="SNMP: Disabled", foreground="gray")
        
        # Reset threshold display
        self.current_threshold_label.config(text="N/A")
        self.baseline_label.config(text="Not Active")
        self.pattern_label.config(text="Stopped")
        
        # Enable controls
        self.interface_combo.config(state="readonly")
        if HAS_SNMP:
            self.snmp_check.config(state="normal")
    
    def process_messages(self):
        """Process messages from monitoring threads"""
        try:
            current_time = datetime.now()
            
            # Initialize update trackers if needed
            if not hasattr(self, 'last_update_time'):
                self.last_update_time = current_time
                self.packet_batch = []
                self.packet_batch_size = 10
                self.max_messages_per_cycle = 50
            
            # Only process messages every 50ms
            if (current_time - self.last_update_time).total_seconds() < 0.05:
                self.root.after(10, self.process_messages)
                return
            
            # Process messages with rate limiting
            message_count = 0
            messages_to_process = []
            
            try:
                while message_count < self.max_messages_per_cycle:
                    message = self.message_queue.get_nowait()
                    messages_to_process.append(message)
                    message_count += 1
            except queue.Empty:
                pass
            
            # Batch process messages
            if messages_to_process:
                self.process_message_batch(messages_to_process)
            
            # Update visualizations if needed
            if hasattr(self, 'last_topology_updates'):
                # Update L2 topology every 2 seconds
                if (current_time - self.last_topology_updates['l2']).total_seconds() >= 2:
                    self.monitor_core.topology.l2_topology.draw(self.l2_ax)
                    self.l2_canvas.draw()
                    self.last_topology_updates['l2'] = current_time
                
                # Update L3 topology every 2 seconds
                if (current_time - self.last_topology_updates['l3']).total_seconds() >= 2:
                    self.monitor_core.topology.l3_topology.draw(self.l3_ax)
                    self.l3_canvas.draw()
                    self.last_topology_updates['l3'] = current_time
            else:
                self.last_topology_updates = {
                    'l2': current_time,
                    'l3': current_time
                }
            
            # Update device list every second
            if not hasattr(self, 'last_device_list_update'):
                self.last_device_list_update = current_time
            elif (current_time - self.last_device_list_update).total_seconds() >= 1:
                self.update_device_list()
                self.last_device_list_update = current_time
            
            # Update last processing time
            self.last_update_time = current_time
            
            # Schedule next check
            self.root.after(10, self.process_messages)
            
        except Exception as e:
            self.show_error(f"Error processing messages: {e}")
            self.root.after(100, self.process_messages)
            
    def process_message_batch(self, messages):
        """Process a batch of messages efficiently"""
        try:
            # Group messages by type for batch processing
            packet_messages = []
            stats_messages = []
            alert_messages = []
            chart_messages = []
            snmp_messages = []
            topology_messages = []
            other_messages = []
            
            for message in messages:
                msg_type = message['type']
                if msg_type == 'packet':
                    packet_messages.append(message['data'])
                elif msg_type == 'stats_update':
                    stats_messages.append(message['data'])
                elif msg_type == 'alert':
                    alert_messages.append(message['data'])
                elif msg_type == 'chart_data':
                    chart_messages.append(message['data'])
                elif msg_type == 'snmp_update':
                    snmp_messages.append(message['data'])
                elif msg_type == 'topology_update':
                    topology_messages.append(message['data'])
                else:
                    other_messages.append(message)
            
            # Process packets in batch
            if packet_messages:
                self.process_packet_batch(packet_messages)
            
            # Process topology updates
            if topology_messages:
                for topology_data in topology_messages:
                    if 'basic_packet' in topology_data:
                        # Handle basic monitoring updates
                        stats = topology_data['stats']
                        basic_packet = topology_data['basic_packet']
                        
                        # Add local host to topology
                        local_mac = self.get_interface_mac(self.monitor_core.interface)
                        if local_mac:
                            self.monitor_core.topology.add_device(
                                local_mac,
                                device_type='host',
                                vendor='Local System',
                                traffic_rate=basic_packet['packets']
                            )
                    else:
                        # Handle regular packet updates
                        src_mac = topology_data.get('src_mac')
                        dst_mac = topology_data.get('dst_mac')
                        if src_mac and dst_mac:
                            self.monitor_core.topology.add_device(src_mac)
                            self.monitor_core.topology.add_device(dst_mac)
                            self.monitor_core.topology.add_connection(src_mac, dst_mac)
            
            # Process stats updates (use most recent)
            if stats_messages:
                self.update_stats(stats_messages[-1])
            
            # Process alerts
            for alert in alert_messages:
                self.add_enhanced_alert(alert)
                if 'mac_address' in alert:
                    self.monitor_core.topology.add_alert(
                        alert['mac_address'],
                        alert['type'],
                        alert['message'],
                        alert.get('severity', 'warning')
                    )
            
            # Process chart data (use most recent)
            if chart_messages:
                latest_chart = chart_messages[-1]
                self.update_chart(latest_chart)
                if 'threshold' in latest_chart:
                    self.current_threshold_label.config(
                        text=f"{latest_chart['threshold']:.1f} pps"
                    )
                if 'baseline_mean' in latest_chart and latest_chart['baseline_mean'] is not None:
                    self.baseline_label.config(
                        text=f"{latest_chart['baseline_mean']:.1f} ± {latest_chart['baseline_std']:.1f} pps"
                    )
            
            # Process SNMP updates
            for snmp_data in snmp_messages:
                self.update_snmp_display(snmp_data)
                if 'mac_table' in snmp_data:
                    for mac, info in snmp_data['mac_table'].items():
                        self.monitor_core.topology.add_device(
                            mac,
                            device_type='endpoint',
                            vendor=self.monitor_core.mac_vendor.get_vendor(mac)
                        )
            
            # Process other messages
            for message in other_messages:
                if message['type'] == 'error':
                    self.show_error(message['data'])
                elif message['type'] == 'status':
                    print(f"Status: {message['data']}")
                    
        except Exception as e:
            self.show_error(f"Error processing message batch: {e}")
    
    def process_packet_batch(self, packets):
        """Process a batch of packets with improved performance"""
        try:
            # Only update visible packet tree
            current_tab = self.packet_notebook.select()
            
            # Pre-allocate lists for batch processing
            l2_updates = []
            l3_updates = []
            all_updates = []
            
            # Process packets in memory first
            for data in packets:
                packet = data['packet']
                packet_time = data['time']
                time_str = packet_time.strftime('%H:%M:%S.%f')[:-3]
                packet_len = len(packet)
                
                # Layer 2 processing
                if Ether in packet:
                    src_mac = packet[Ether].src
                    dst_mac = packet[Ether].dst
                    eth_type = packet[Ether].type
                    
                    # Update L2 topology
                    self.monitor_core.topology.l2_topology.add_device(
                        src_mac,
                        device_type='endpoint',
                        vendor=self.monitor_core.mac_vendor.get_vendor(src_mac)
                    )
                    self.monitor_core.topology.l2_topology.add_device(
                        dst_mac,
                        device_type='endpoint',
                        vendor=self.monitor_core.mac_vendor.get_vendor(dst_mac)
                    )
                    self.monitor_core.topology.l2_topology.add_connection(src_mac, dst_mac)
                    
                    # Update L2 tree if visible
                    if str(self.l2_packet_tree) == current_tab:
                        self.l2_packet_tree.insert('', 0, values=(
                            time_str,
                            src_mac,
                            dst_mac,
                            hex(eth_type),
                            packet_len,
                            self.get_l2_info(packet)
                        ))
                
                # Layer 3 processing
                if IP in packet:
                    src_ip = packet[IP].src
                    dst_ip = packet[IP].dst
                    protocol = packet[IP].proto
                    
                    # Update L3 topology
                    self.monitor_core.topology.l3_topology.add_device(
                        src_ip,
                        device_type='host',
                        hostname=self.monitor_core.topology.get_hostname(src_ip)
                    )
                    self.monitor_core.topology.l3_topology.add_device(
                        dst_ip,
                        device_type='host',
                        hostname=self.monitor_core.topology.get_hostname(dst_ip)
                    )
                    self.monitor_core.topology.l3_topology.add_connection(src_ip, dst_ip)
                    
                    # Update L3 tree if visible
                    if str(self.l3_packet_tree) == current_tab:
                        self.l3_packet_tree.insert('', 0, values=(
                            time_str,
                            src_ip,
                            dst_ip,
                            self.get_ip_protocol(protocol),
                            packet_len,
                            self.get_l3_info(packet)
                        ))
                
                # Update all traffic view if visible
                if str(self.packet_tree) == current_tab:
                    info = self.get_packet_info(packet)
                    self.packet_tree.insert('', 0, values=(
                        time_str,
                        info['source'],
                        info['destination'],
                        info['protocol'],
                        packet_len,
                        info['info']
                    ))
            
            # Limit packet lists for visible tab only
            if str(self.l2_packet_tree) == current_tab:
                children = self.l2_packet_tree.get_children()
                if len(children) > 1000:
                    for item in children[1000:]:
                        self.l2_packet_tree.delete(item)
            elif str(self.l3_packet_tree) == current_tab:
                children = self.l3_packet_tree.get_children()
                if len(children) > 1000:
                    for item in children[1000:]:
                        self.l3_packet_tree.delete(item)
            elif str(self.packet_tree) == current_tab:
                children = self.packet_tree.get_children()
                if len(children) > 1000:
                    for item in children[1000:]:
                        self.packet_tree.delete(item)
                        
        except Exception as e:
            self.show_error(f"Error processing packet batch: {e}")
        except KeyboardInterrupt:
            self.handle_interrupt()
    
    def handle_interrupt(self):
        """Handle keyboard interrupt gracefully"""
        try:
            # Stop monitoring
            if hasattr(self, 'monitor_core'):
                self.monitor_core.stop_monitoring()
            
            # Clear message queue
            try:
                while True:
                    self.message_queue.get_nowait()
            except queue.Empty:
                pass
            
            # Stop GUI updates
            if hasattr(self, 'update_job'):
                self.root.after_cancel(self.update_job)
            
            # Quit application
            self.root.quit()
        except Exception as e:
            print(f"Error during shutdown: {e}")
            sys.exit(1)
    

    def update_threshold_display(self, data):
        """Update threshold and pattern display"""
        if 'threshold' in data:
            self.current_threshold_label.config(
                text=f"{data['threshold']:.1f} pps"
            )
        if 'baseline_mean' in data and data['baseline_mean'] is not None:
            self.baseline_label.config(
                text=f"{data['baseline_mean']:.1f} ± {data['baseline_std']:.1f} pps"
            )
            # Update pattern status
            hour = datetime.now().hour
            if hour in (9, 10, 11, 12, 13, 14, 15, 16, 17):  # Business hours
                pattern_text = "Business Hours Pattern"
            elif hour in (18, 19, 20, 21, 22):  # Evening
                pattern_text = "Evening Pattern"
            elif hour in (23, 0, 1, 2, 3, 4, 5):  # Night
                pattern_text = "Night Pattern"
            else:  # Early morning
                pattern_text = "Morning Pattern"
            self.pattern_label.config(text=pattern_text)
    
    def update_topology_views(self):
        """Update topology visualizations"""
        current_time = datetime.now()
        if not hasattr(self, 'last_topology_updates'):
            self.last_topology_updates = {
                'l2': current_time,
                'l3': current_time
            }
        
        # Update L2 topology every 2 seconds
        if (current_time - self.last_topology_updates['l2']).total_seconds() >= 2:
            try:
                self.monitor_core.topology.l2_topology.draw(self.l2_ax)
                self.l2_canvas.draw()
                self.last_topology_updates['l2'] = current_time
            except Exception as e:
                self.show_error(f"Error updating L2 topology: {e}")
        
        # Update L3 topology every 2 seconds
        if (current_time - self.last_topology_updates['l3']).total_seconds() >= 2:
            try:
                self.monitor_core.topology.l3_topology.draw(self.l3_ax)
                self.l3_canvas.draw()
                self.last_topology_updates['l3'] = current_time
            except Exception as e:
                self.show_error(f"Error updating L3 topology: {e}")
    
    def process_messages(self):
        """Process messages from monitoring threads"""
        try:
            current_time = datetime.now()
            
            # Initialize update trackers if needed
            if not hasattr(self, 'last_update_time'):
                self.last_update_time = current_time
                self.packet_batch = []
                self.packet_batch_size = 10
                self.max_messages_per_cycle = 50
            
            # Only process messages every 50ms
            if (current_time - self.last_update_time).total_seconds() < 0.05:
                self.root.after(10, self.process_messages)
                return
            
            # Process messages with rate limiting
            message_count = 0
            messages_to_process = []
            
            try:
                while message_count < self.max_messages_per_cycle:
                    message = self.message_queue.get_nowait()
                    messages_to_process.append(message)
                    message_count += 1
            except queue.Empty:
                pass
            
            # Batch process messages
            if messages_to_process:
                self.process_message_batch(messages_to_process)
            
            # Update visualizations
            self.update_topology_views()
            
            # Update device list every second
            if not hasattr(self, 'last_device_list_update'):
                self.last_device_list_update = current_time
            elif (current_time - self.last_device_list_update).total_seconds() >= 1:
                self.update_device_list()
                self.last_device_list_update = current_time
            
            # Update last processing time
            self.last_update_time = current_time
            
            # Schedule next check
            self.root.after(10, self.process_messages)
            
        except Exception as e:
            self.show_error(f"Error processing messages: {e}")
            self.root.after(100, self.process_messages)
    
    def get_l2_info(self, packet):
        """Get Layer 2 packet info"""
        info = []
        
        if Ether in packet:
            # Check for special Layer 2 protocols
            if packet[Ether].type == 0x8100:  # VLAN
                info.append(f"VLAN {packet[Ether].vlan}")
            elif packet[Ether].type == 0x88cc:  # LLDP
                info.append("LLDP")
            elif packet[Ether].type == 0x8942:  # BDDP
                info.append("BDDP")
            
            # Add broadcast/multicast info
            dst = packet[Ether].dst.lower()
            if dst == "ff:ff:ff:ff:ff:ff":
                info.append("Broadcast")
            elif dst.startswith(("01:00:5e", "33:33")):
                info.append("Multicast")
        
        return " | ".join(info) if info else "Standard Frame"
    
    def get_ip_protocol(self, proto):
        """Convert IP protocol number to name"""
        protocols = {
            1: "ICMP",
            2: "IGMP",
            6: "TCP",
            17: "UDP",
            89: "OSPF",
            132: "SCTP"
        }
        return protocols.get(proto, str(proto))
    
    def get_l3_info(self, packet):
        """Get Layer 3 packet info"""
        info = []
        
        if IP in packet:
            # Add IP specific info
            ip = packet[IP]
            info.append(f"TTL: {ip.ttl}")
            
            if ip.flags:
                flag_str = []
                if ip.flags.DF:
                    flag_str.append("DF")
                if ip.flags.MF:
                    flag_str.append("MF")
                info.append(f"Flags: {','.join(flag_str)}")
            
            # Add upper layer protocol info
            if TCP in packet:
                tcp = packet[TCP]
                flags = []
                if tcp.flags.S:
                    flags.append("SYN")
                if tcp.flags.A:
                    flags.append("ACK")
                if tcp.flags.F:
                    flags.append("FIN")
                if tcp.flags.R:
                    flags.append("RST")
                if tcp.flags.P:
                    flags.append("PSH")
                info.append(f"Ports: {tcp.sport}->{tcp.dport}")
                if flags:
                    info.append(f"Flags: {','.join(flags)}")
            
            elif UDP in packet:
                udp = packet[UDP]
                info.append(f"Ports: {udp.sport}->{udp.dport}")
            
            elif ICMP in packet:
                icmp = packet[ICMP]
                info.append(f"Type: {icmp.type}")
                if icmp.type == 8:  # Echo request
                    info.append("Echo Request")
                elif icmp.type == 0:  # Echo reply
                    info.append("Echo Reply")
        
        return " | ".join(info) if info else "IP Packet"
    
    def get_packet_info(self, packet):
        """Get complete packet info for all traffic view"""
        info = {
            'protocol': 'Unknown',
            'source': '',
            'destination': '',
            'info': ''
        }
        
        if Ether in packet:
            info['source'] = packet[Ether].src
            info['destination'] = packet[Ether].dst
            
            if IP in packet:
                info['protocol'] = 'IP'
                info['source'] = f"{packet[IP].src}"
                info['destination'] = f"{packet[IP].dst}"
                
                if TCP in packet:
                    info['protocol'] = 'TCP'
                    info['source'] += f":{packet[TCP].sport}"
                    info['destination'] += f":{packet[TCP].dport}"
                    flags = []
                    if packet[TCP].flags.S:
                        flags.append("SYN")
                    if packet[TCP].flags.A:
                        flags.append("ACK")
                    if packet[TCP].flags.F:
                        flags.append("FIN")
                    if packet[TCP].flags.R:
                        flags.append("RST")
                    if packet[TCP].flags.P:
                        flags.append("PSH")
                    info['info'] = f"Flags: {','.join(flags)}"
                
                elif UDP in packet:
                    info['protocol'] = 'UDP'
                    info['source'] += f":{packet[UDP].sport}"
                    info['destination'] += f":{packet[UDP].dport}"
                
                elif ICMP in packet:
                    info['protocol'] = 'ICMP'
                    info['info'] = f"Type: {packet[ICMP].type}"
            
            elif ARP in packet:
                info['protocol'] = 'ARP'
                info['source'] = packet[ARP].psrc
                info['destination'] = packet[ARP].pdst
                info['info'] = 'Request' if packet[ARP].op == 1 else 'Reply'
        
        return info
    
    def update_stats(self, stats):
        """Update enhanced statistics display"""
        for key, value in stats.items():
            if key in self.stats_labels:
                if key == 'uptime':
                    hours = value // 3600
                    minutes = (value % 3600) // 60
                    seconds = value % 60
                    formatted_value = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
                else:
                    formatted_value = f"{value:,}"
                
                self.stats_labels[key].config(text=formatted_value)
    
    def add_enhanced_alert(self, alert):
        """Add enhanced alert to the alerts tree"""
        try:
            # Handle missing or invalid timestamp
            try:
                timestamp = datetime.fromisoformat(alert.get('timestamp', datetime.now().isoformat())).strftime('%H:%M:%S')
            except (ValueError, TypeError):
                timestamp = datetime.now().strftime('%H:%M:%S')
            
            # Get alert details with defaults
            alert_type = alert.get('type', 'UNKNOWN')
            severity = alert.get('severity', 'warning')
            vendor = alert.get('vendor', 'Unknown')
            message = alert.get('message', 'No message provided')
            
            # Insert enhanced alert
            item = self.alerts_tree.insert('', 0, values=(
                timestamp,
                alert_type,
                severity.upper(),
                vendor,
                message
            ))
            
            # Color code by severity
            if severity == 'critical':
                self.alerts_tree.item(item, tags=('critical',))
            elif severity == 'warning':
                self.alerts_tree.item(item, tags=('warning',))
            
            # Configure tag colors
            self.alerts_tree.tag_configure('critical', foreground='red')
            self.alerts_tree.tag_configure('warning', foreground='orange')
            
            # Show the new alert
            self.alerts_tree.see(item)
            
            # Limit alerts displayed (keep most recent 100)
            children = self.alerts_tree.get_children()
            if len(children) > 100:
                for old_item in children[100:]:
                    self.alerts_tree.delete(old_item)
            
            return item
                
        except Exception as e:
            print(f"Error adding alert: {e}")
            return None
    
    def update_device_list(self):
        """Update the device list display with improved performance"""
        try:
            current_time = datetime.now()
            
            # Only update every second
            if hasattr(self, 'last_device_update'):
                if (current_time - self.last_device_update).total_seconds() < 1.0:
                    return
            
            # Get current items
            current_items = self.device_tree.get_children()
            current_macs = {self.device_tree.item(item)['values'][2] for item in current_items}
            
            # Get recent devices
            recent_devices = sorted(
                self.monitor_core.devices.values(),
                key=lambda d: d['last_seen'],
                reverse=True
            )[:10]
            
            # Track which items to keep
            seen_macs = set()
            
            # Update or add new devices
            for device in recent_devices:
                mac = device['mac']
                seen_macs.add(mac)
                values = (
                    device['vendor'][:20],  # Truncate long vendor names
                    device['device_type'][:15],  # Truncate long device types
                    mac
                )
                
                if mac in current_macs:
                    # Update existing item
                    for item in current_items:
                        if self.device_tree.item(item)['values'][2] == mac:
                            self.device_tree.item(item, values=values)
                            break
                else:
                    # Add new item
                    self.device_tree.insert('', 'end', values=values)
            
            # Remove old items
            for item in current_items:
                if self.device_tree.item(item)['values'][2] not in seen_macs:
                    self.device_tree.delete(item)
            
            self.last_device_update = current_time
            
        except Exception as e:
            self.show_error(f"Error updating device list: {e}")
    
    def update_chart(self, data):
        """Update the broadcast traffic chart"""
        if not data['timestamps'] or not data['rates']:
            return
        
        # Clear and redraw
        self.ax.clear()
        
        # Plot data
        times = [t.strftime('%H:%M:%S') for t in data['timestamps'][-20:]]
        rates = data['rates'][-20:]
        
        self.ax.plot(range(len(rates)), rates, 'b-', linewidth=2, marker='o', markersize=4)
        self.ax.set_title('Broadcast Traffic Rate (Enhanced Monitoring)')
        self.ax.set_xlabel('Time')
        self.ax.set_ylabel('Packets/sec')
        self.ax.grid(True, alpha=0.3)
        
        # Set x-axis labels
        if len(times) > 1:
            step = max(1, len(times) // 5)
            self.ax.set_xticks(range(0, len(times), step))
            self.ax.set_xticklabels([times[i] for i in range(0, len(times), step)], rotation=45)
        
        # Highlight threshold line
        if hasattr(self, 'threshold_var'):
            threshold = self.threshold_var.get()
            self.ax.axhline(y=threshold, color='r', linestyle='--', alpha=0.7, label=f'Threshold ({threshold})')
            self.ax.legend()
        
        self.fig.tight_layout()
        self.chart_canvas.draw()
    
    def update_snmp_display(self, switch_data):
        """Update SNMP-related displays"""
        # This could update a separate SNMP status panel if needed
        pass
    
    def show_alert_details(self):
        """Show detailed information about selected alert"""
        selection = self.alerts_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select an alert to view details")
            return
        
        # Find the alert in our data
        item = selection[0]
        index = self.alerts_tree.index(item)
        
        if index < len(self.monitor_core.alerts):
            alert = self.monitor_core.alerts[-(index + 1)]  # Reverse order
            
            # Create details window
            details_window = tk.Toplevel(self.root)
            details_window.title("Alert Details")
            details_window.geometry("600x500")
            
            # Details text widget
            details_text = scrolledtext.ScrolledText(details_window, wrap=tk.WORD)
            details_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
            
            # Format alert details
            details_text.insert(tk.END, f"Alert Details\n{'='*50}\n\n")
            details_text.insert(tk.END, f"Timestamp: {alert['timestamp']}\n")
            details_text.insert(tk.END, f"Type: {alert['type']}\n")
            details_text.insert(tk.END, f"Severity: {alert['severity']}\n")
            details_text.insert(tk.END, f"Interface: {alert['interface']}\n")
            details_text.insert(tk.END, f"Message: {alert['message']}\n\n")
            
            # Enhanced details
            if 'vendor' in alert:
                details_text.insert(tk.END, f"Vendor: {alert['vendor']}\n")
            if 'device_type' in alert:
                details_text.insert(tk.END, f"Device Type: {alert['device_type']}\n")
            if 'mac_address' in alert:
                details_text.insert(tk.END, f"MAC Address: {alert['mac_address']}\n")
            if 'ip_address' in alert:
                details_text.insert(tk.END, f"IP Address: {alert['ip_address']}\n")
            if 'broadcast_rate' in alert:
                details_text.insert(tk.END, f"Broadcast Rate: {alert['broadcast_rate']} packets/sec\n")
            if 'threshold' in alert:
                details_text.insert(tk.END, f"Threshold: {alert['threshold']} packets/sec\n")
            
            # Additional technical details
            details_text.insert(tk.END, f"\nTechnical Details\n{'-'*30}\n")
            for key, value in alert.items():
                if key not in ['timestamp', 'type', 'severity', 'interface', 'message', 'vendor', 'device_type', 'mac_address', 'ip_address', 'broadcast_rate', 'threshold']:
                    details_text.insert(tk.END, f"{key}: {value}\n")
            
            details_text.config(state=tk.DISABLED)
    
    def clear_alerts(self):
        """Clear all alerts"""
        for item in self.alerts_tree.get_children():
            self.alerts_tree.delete(item)
        self.monitor_core.alerts.clear()
    
    def export_alerts(self):
        """Export enhanced alerts to JSON file"""
        if not self.monitor_core.alerts:
            messagebox.showinfo("Export", "No alerts to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        
        if filename:
            if self.monitor_core.export_alerts(filename):
                messagebox.showinfo("Export", f"Enhanced alerts and device data exported to {filename}")
            else:
                messagebox.showerror("Export", "Failed to export alerts")
    
    def get_interface_mac(self, interface_name):
        """Get MAC address of network interface"""
        try:
            if HAS_NETIFACES:
                addrs = netifaces.ifaddresses(interface_name)
                if netifaces.AF_LINK in addrs:
                    return addrs[netifaces.AF_LINK][0]['addr'].lower()
            
            # Fallback using psutil
            for nic, addrs in psutil.net_if_addrs().items():
                if nic == interface_name:
                    for addr in addrs:
                        if addr.family == psutil.AF_LINK:
                            return addr.address.lower()
            
            return None
        except Exception as e:
            self.show_error(f"Error getting interface MAC: {e}")
            return None
    
    def show_error(self, error_message):
        """Show error message"""
        print(f"Error: {error_message}")
        # Could show in status bar or log panel
    
    def on_packet_selected(self, event):
        """Handle packet selection in the packet tree"""
        try:
            selection = self.packet_tree.selection()
            if not selection:
                return
            
            item = selection[0]
            packet_index = self.packet_tree.index(item)
            
            if 0 <= packet_index < len(self.monitor_core.recent_packets):
                packet = self.monitor_core.recent_packets[packet_index]
                
                # Clear previous details
                self.packet_details.delete('1.0', tk.END)
                
                # Add packet summary
                self.packet_details.insert(tk.END, "Packet Details:\n", 'heading')
                self.packet_details.insert(tk.END, "="*50 + "\n\n")
                
                # Layer 2 info
                if Ether in packet:
                    eth = packet[Ether]
                    self.packet_details.insert(tk.END, "Ethernet Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Source MAC: {eth.src}\n")
                    self.packet_details.insert(tk.END, f"Destination MAC: {eth.dst}\n")
                    self.packet_details.insert(tk.END, f"Type: {hex(eth.type)}\n\n")
                
                # IP info
                if IP in packet:
                    ip = packet[IP]
                    self.packet_details.insert(tk.END, "IP Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Source IP: {ip.src}\n")
                    self.packet_details.insert(tk.END, f"Destination IP: {ip.dst}\n")
                    self.packet_details.insert(tk.END, f"Protocol: {ip.proto}\n")
                    self.packet_details.insert(tk.END, f"TTL: {ip.ttl}\n\n")
                
                # TCP info
                if TCP in packet:
                    tcp = packet[TCP]
                    self.packet_details.insert(tk.END, "TCP Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Source Port: {tcp.sport}\n")
                    self.packet_details.insert(tk.END, f"Destination Port: {tcp.dport}\n")
                    self.packet_details.insert(tk.END, f"Flags: {tcp.flags}\n")
                    self.packet_details.insert(tk.END, f"Sequence: {tcp.seq}\n")
                    self.packet_details.insert(tk.END, f"Acknowledgment: {tcp.ack}\n\n")
                
                # UDP info
                elif UDP in packet:
                    udp = packet[UDP]
                    self.packet_details.insert(tk.END, "UDP Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Source Port: {udp.sport}\n")
                    self.packet_details.insert(tk.END, f"Destination Port: {udp.dport}\n")
                    self.packet_details.insert(tk.END, f"Length: {udp.len}\n\n")
                
                # ICMP info
                elif ICMP in packet:
                    icmp = packet[ICMP]
                    self.packet_details.insert(tk.END, "ICMP Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Type: {icmp.type}\n")
                    self.packet_details.insert(tk.END, f"Code: {icmp.code}\n\n")
                
                # ARP info
                elif ARP in packet:
                    arp = packet[ARP]
                    self.packet_details.insert(tk.END, "ARP Layer:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"Operation: {'Request' if arp.op == 1 else 'Reply'}\n")
                    self.packet_details.insert(tk.END, f"Sender MAC: {arp.hwsrc}\n")
                    self.packet_details.insert(tk.END, f"Sender IP: {arp.psrc}\n")
                    self.packet_details.insert(tk.END, f"Target MAC: {arp.hwdst}\n")
                    self.packet_details.insert(tk.END, f"Target IP: {arp.pdst}\n\n")
                
                # Raw payload
                if Raw in packet:
                    raw = packet[Raw]
                    self.packet_details.insert(tk.END, "Payload:\n", 'subheading')
                    self.packet_details.insert(tk.END, f"{raw.load}\n\n")
                
                # Configure tags
                self.packet_details.tag_configure('heading', font=('Arial', 12, 'bold'))
                self.packet_details.tag_configure('subheading', font=('Arial', 10, 'bold'))
                
        except Exception as e:
            self.show_error(f"Error displaying packet details: {e}")


def main():
    """Main application entry point"""
    
    # Check for required permissions
    if sys.platform != 'win32' and os.geteuid() != 0:
        print("Note: Some network monitoring features require root privileges")
        print("Run with 'sudo python network_monitor_gui.py' for full functionality")
    
    # Show dependency status
    print("\n" + "="*60)
    print("Network Loop Monitor Pro - Enhanced Edition")
    print("="*60)
    
    print(f"SUCCESS: Core monitoring: Available")
    print(f"{'SUCCESS:' if HAS_NETIFACES else 'WARNING:'} netifaces: {'Available' if HAS_NETIFACES else 'Not installed (using fallback)'}")
    print(f"{'SUCCESS:' if HAS_MAC_LOOKUP else 'WARNING:'} mac_vendor_lookup: {'Available' if HAS_MAC_LOOKUP else 'Not installed'}")
    print(f"{'SUCCESS:' if HAS_SNMP else 'WARNING:'} pysnmp: {'Available' if HAS_SNMP else 'Not installed'}")
    
    if not HAS_MAC_LOOKUP:
        print("\nTo enable vendor lookup: pip install mac-vendor-lookup")
    if not HAS_SNMP:
        print("To enable SNMP monitoring: pip install pysnmp")
    
    print("\nStarting GUI...")
    
    # Create and run enhanced GUI
    root = tk.Tk()
    
    try:
        app = NetworkMonitorGUI(root)
        
        # Handle window closing
        def on_closing():
            if app.is_monitoring:
                app.monitor_core.stop_monitoring()
            root.destroy()
        
        root.protocol("WM_DELETE_WINDOW", on_closing)
        root.mainloop()
        
    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        print(f"Error: {e}")
        print(f"Full traceback:\n{error_details}")
        
        # Try to show error dialog if Tkinter is working
        try:
            messagebox.showerror("Startup Error", f"Failed to start application:\n\n{e}\n\nSee console for details.")
        except:
            print("Could not show error dialog - Tkinter may not be available")
        
        input("Press Enter to exit...")


if __name__ == "__main__":
    main()