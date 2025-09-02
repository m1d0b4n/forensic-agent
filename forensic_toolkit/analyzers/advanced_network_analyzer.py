#!/usr/bin/env python3
"""
Module d'analyse réseau avancée
===============================
"""

import os
import subprocess
import json
import re
from pathlib import Path
from datetime import datetime
from pathlib import Path

class AdvancedNetworkAnalyzer:
    """Analyseur réseau avancé."""
    
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self.network_dir = self.output_dir / "network_analysis"
        self.network_dir.mkdir(parents=True, exist_ok=True)
    
    def analyze_network_traffic(self, pcap_file=None):
        """Analyse complète du trafic réseau."""
        print("🌐 Analyse réseau avancée...")
        
        results = {
            'dns_analysis': self._analyze_dns_traffic(pcap_file),
            'http_analysis': self._analyze_http_traffic(pcap_file),
            'ssl_analysis': self._analyze_ssl_traffic(pcap_file),
            'c2_detection': self._detect_c2_communication(pcap_file),
            'geolocation': self._geolocate_ips(pcap_file),
            'protocol_analysis': self._analyze_protocols(pcap_file)
        }
        
        return results
    
    def _analyze_dns_traffic(self, pcap_file):
        """Analyse du trafic DNS."""
        if not pcap_file:
            return self._extract_dns_from_memory()
        
        try:
            cmd = ['tshark', '-r', str(pcap_file), '-Y', 'dns', '-T', 'fields', 
                   '-e', 'dns.qry.name', '-e', 'dns.resp.addr']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                dns_file = self.network_dir / "dns_queries.txt"
                with open(dns_file, 'w') as f:
                    f.write(result.stdout)
                
                # Analyser les domaines suspects
                suspicious_domains = self._detect_suspicious_domains(result.stdout)
                return suspicious_domains
                
        except Exception as e:
            print(f"⚠️ Erreur analyse DNS: {e}")
        return []
    
    def _detect_suspicious_domains(self, dns_data):
        """Détecte les domaines suspects."""
        suspicious_patterns = [
            r'.*\.tk$',  # Domaines .tk souvent malveillants
            r'.*\.ml$',  # Domaines .ml suspects
            r'.*dyndns\.org$',  # DNS dynamiques
            r'.*no-ip\.org$',
            r'.*\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}.*',  # Domaines avec IPs
            r'.*[a-f0-9]{32}.*',  # Domaines avec hashes
        ]
        
        suspicious_domains = []
        for line in dns_data.split('\n'):
            if line.strip():
                domain = line.split('\t')[0] if '\t' in line else line
                for pattern in suspicious_patterns:
                    if re.match(pattern, domain):
                        suspicious_domains.append({
                            'domain': domain,
                            'reason': pattern,
                            'risk': 'HIGH'
                        })
                        break
        
        if suspicious_domains:
            sus_file = self.network_dir / "suspicious_domains.json"
            with open(sus_file, 'w') as f:
                json.dump(suspicious_domains, f, indent=2)
        
        return suspicious_domains
    
    def _analyze_http_traffic(self, pcap_file):
        """Analyse du trafic HTTP."""
        if not pcap_file:
            return []
        
        try:
            cmd = ['tshark', '-r', str(pcap_file), '-Y', 'http', '-T', 'fields',
                   '-e', 'http.host', '-e', 'http.request.uri', '-e', 'http.user_agent']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                http_file = self.network_dir / "http_traffic.txt"
                with open(http_file, 'w') as f:
                    f.write(result.stdout)
                
                # Analyser les User-Agents suspects
                suspicious_ua = self._detect_suspicious_user_agents(result.stdout)
                return suspicious_ua
                
        except Exception as e:
            print(f"⚠️ Erreur analyse HTTP: {e}")
        return []
    
    def _detect_suspicious_user_agents(self, http_data):
        """Détecte les User-Agents suspects."""
        suspicious_ua_patterns = [
            'curl',
            'wget',
            'python',
            'powershell',
            'bot',
            'crawler',
            'scanner'
        ]
        
        suspicious_ua = []
        for line in http_data.split('\n'):
            if line.strip():
                parts = line.split('\t')
                if len(parts) >= 3:
                    user_agent = parts[2].lower()
                    for pattern in suspicious_ua_patterns:
                        if pattern in user_agent:
                            suspicious_ua.append({
                                'host': parts[0],
                                'uri': parts[1],
                                'user_agent': parts[2],
                                'risk': 'MEDIUM'
                            })
                            break
        
        return suspicious_ua
    
    def _detect_c2_communication(self, pcap_file):
        """Détecte les communications de Command & Control."""
        if not pcap_file:
            return []
        
        c2_indicators = []
        
        try:
            # Rechercher des patterns de communication périodique
            cmd = ['tshark', '-r', str(pcap_file), '-T', 'fields',
                   '-e', 'frame.time_epoch', '-e', 'ip.src', '-e', 'ip.dst', '-e', 'frame.len']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Analyser la périodicité des communications
                connections = {}
                for line in result.stdout.split('\n'):
                    if line.strip():
                        parts = line.split('\t')
                        if len(parts) >= 4:
                            timestamp = float(parts[0])
                            src_dst = f"{parts[1]}-{parts[2]}"
                            
                            if src_dst not in connections:
                                connections[src_dst] = []
                            connections[src_dst].append(timestamp)
                
                # Détecter les communications régulières (potentiel C2)
                for conn, timestamps in connections.items():
                    if len(timestamps) > 10:  # Au moins 10 communications
                        intervals = []
                        for i in range(1, len(timestamps)):
                            intervals.append(timestamps[i] - timestamps[i-1])
                        
                        # Vérifier la régularité
                        if intervals:
                            avg_interval = sum(intervals) / len(intervals)
                            variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
                            
                            # Faible variance = communication régulière
                            if variance < avg_interval * 0.1:
                                c2_indicators.append({
                                    'connection': conn,
                                    'avg_interval': avg_interval,
                                    'variance': variance,
                                    'count': len(timestamps),
                                    'risk': 'HIGH'
                                })
            
            if c2_indicators:
                c2_file = self.network_dir / "c2_indicators.json"
                with open(c2_file, 'w') as f:
                    json.dump(c2_indicators, f, indent=2)
            
        except Exception as e:
            print(f"⚠️ Erreur détection C2: {e}")
        
        return c2_indicators
    
    def _geolocate_ips(self, pcap_file):
        """Géolocalise les adresses IP."""
        if not pcap_file:
            return []
        
        try:
            # Extraire les IPs uniques
            cmd = ['tshark', '-r', str(pcap_file), '-T', 'fields', '-e', 'ip.dst']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                ips = set()
                for line in result.stdout.split('\n'):
                    if line.strip() and self._is_public_ip(line.strip()):
                        ips.add(line.strip())
                
                # Sauvegarder les IPs pour géolocalisation externe
                geo_file = self.network_dir / "external_ips.txt"
                with open(geo_file, 'w') as f:
                    for ip in sorted(ips):
                        f.write(f"{ip}\n")
                
                print(f"📍 {len(ips)} IPs externes identifiées: {geo_file}")
                return list(ips)
                
        except Exception as e:
            print(f"⚠️ Erreur géolocalisation: {e}")
        return []
    
    def _is_public_ip(self, ip):
        """Vérifie si une IP est publique."""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            
            # Exclure les IPs privées
            first = int(parts[0])
            second = int(parts[1])
            
            if first == 10:  # 10.0.0.0/8
                return False
            elif first == 172 and 16 <= second <= 31:  # 172.16.0.0/12
                return False
            elif first == 192 and second == 168:  # 192.168.0.0/16
                return False
            elif first == 127:  # 127.0.0.0/8
                return False
            
            return True
            
        except:
            return False
    
    def _extract_dns_from_memory(self):
        """Extrait les requêtes DNS depuis la mémoire/logs."""
        # Implémentation pour extraire DNS depuis les logs système
        print("📡 Extraction DNS depuis les logs système...")
        return []

    def _analyze_ssl_traffic(self, pcap_file):
        """Analyse du trafic SSL/TLS."""
        ssl_analysis = {
            'ssl_connections': [],
            'certificate_issues': [],
            'cipher_analysis': [],
            'anomalies': []
        }
        
        if not pcap_file:
            return ssl_analysis
        
        try:
            # Simulation d'analyse SSL avec tshark
            cmd = [
                'tshark', '-r', str(pcap_file), 
                '-Y', 'ssl.handshake.type == 1',
                '-T', 'fields',
                '-e', 'ip.src', '-e', 'ip.dst', '-e', 'tcp.port'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if line:
                        parts = line.split('\t')
                        if len(parts) >= 3:
                            ssl_analysis['ssl_connections'].append({
                                'src_ip': parts[0],
                                'dst_ip': parts[1],
                                'port': parts[2],
                                'timestamp': datetime.now().isoformat()
                            })
            
        except Exception as e:
            print(f"⚠️ Erreur analyse SSL: {e}")
        
        return ssl_analysis
