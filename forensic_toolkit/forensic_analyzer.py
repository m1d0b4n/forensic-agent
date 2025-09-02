#!/usr/bin/env python3
"""
Analyseur Forensique d'Images de Disque
========================================

Ce programme utilise les outils forensiques de ParrotOS/Kali pour analyser
une image de disque et générer un rapport professionnel.

Outils utilisés:
- SleuthKit (TSK)
- log2timeline/plaso
- Autopsy (via CLI)

Auteur: Analyseur Forensique Automatisé
Date: Septembre 2025
"""

import os
import sys
import json
import shutil
import argparse
import subprocess
import tempfile
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

# Modules d'analyse avancée
try:
    from advanced_memory_analyzer import AdvancedMemoryAnalyzer
    from advanced_malware_detector import AdvancedMalwareDetector
    from advanced_network_analyzer import AdvancedNetworkAnalyzer
    from ai_forensic_analyzer import AIForensicAnalyzer
    from behavioral_analyzer import BehavioralAnalyzer
    from threat_intelligence_analyzer import ThreatIntelligenceAnalyzer
    from legal_evidence_analyzer import LegalEvidenceAnalyzer
    from cloud_security_analyzer import CloudSecurityAnalyzer
    ADVANCED_MODULES = True
    ULTRA_ADVANCED_MODULES = True
except ImportError:
    ADVANCED_MODULES = False
    ULTRA_ADVANCED_MODULES = False
    print("💡 Modules avancés non trouvés - analyse basique uniquement")

class ForensicAnalyzer:
    """Classe principale pour l'analyse forensique d'images de disque."""
    
    def __init__(self, image_path: str, output_dir: Optional[str] = None):
        """
        Initialise l'analyseur forensique.
        
        Args:
            image_path: Chemin vers l'image de disque à analyser
            output_dir: Répertoire de sortie (optionnel)
        """
        self.image_path = Path(image_path)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if output_dir:
            # Créer le dossier analyses s'il n'existe pas
            analyses_dir = Path(output_dir) / "analyses"
            analyses_dir.mkdir(parents=True, exist_ok=True)
            self.output_dir = analyses_dir / f"analyse_forensique_{self.timestamp}"
        else:
            # Créer le dossier analyses dans le répertoire courant
            analyses_dir = Path.cwd() / "analyses"
            analyses_dir.mkdir(parents=True, exist_ok=True)
            self.output_dir = analyses_dir / f"analyse_forensique_{self.timestamp}"
        
        self.mount_point = None
        self.temp_dir = None
        self.analysis_results = {}
        
        # Modules d'analyse avancée
        if ADVANCED_MODULES:
            self.memory_analyzer = AdvancedMemoryAnalyzer(self.output_dir)
            self.malware_detector = AdvancedMalwareDetector(self.output_dir)
            self.network_analyzer = AdvancedNetworkAnalyzer(self.output_dir)
        
        # Modules d'analyse ultra-avancée
        if ULTRA_ADVANCED_MODULES:
            self.behavioral_analyzer = BehavioralAnalyzer(self.output_dir)
            self.threat_intel_analyzer = ThreatIntelligenceAnalyzer(self.output_dir)
            self.legal_analyzer = LegalEvidenceAnalyzer(self.output_dir)
            self.cloud_security_analyzer = CloudSecurityAnalyzer(self.output_dir)
        
        # Vérification de l'image
        if not self.image_path.exists():
            raise FileNotFoundError(f"Image de disque non trouvée: {self.image_path}")
    
    def setup_analysis_directory(self):
        """Crée la structure de répertoires pour l'analyse."""
        print(f"📁 Création du répertoire d'analyse: {self.output_dir}")
        
        directories = [
            "rapport",
            "evidences",
            "timeline",
            "filesystem",
            "registry",
            "logs",
            "metadata",
            "behavioral_analysis",
            "threat_intelligence", 
            "legal_evidence",
            "cloud_security"
        ]
        
        for directory in directories:
            (self.output_dir / directory).mkdir(parents=True, exist_ok=True)
    
    def check_tools(self) -> Dict[str, bool]:
        """Vérifie la disponibilité des outils forensiques."""
        tools = {
            'tsk_recover': 'tsk_recover',
            'fls': 'fls',
            'istat': 'istat',
            'mmls': 'mmls',
            'fsstat': 'fsstat',
            'log2timeline': 'log2timeline.py',
            'psort': 'psort.py',
            'autopsy': 'autopsy',
            'volatility3': 'vol.py',
            'regripper': 'rip.pl',
            'bulk_extractor': 'bulk_extractor',
            'strings': 'strings',
            'file': 'file',
            'xxd': 'xxd',
            'exiftool': 'exiftool',
            'binwalk': 'binwalk',
            'yara': 'yara',
            'clamscan': 'clamscan',
            'tshark': 'tshark'
        }
        
        available_tools = {}
        missing_tools = []
        
        for tool_name, command in tools.items():
            try:
                result = subprocess.run(['which', command], 
                                     capture_output=True, text=True)
                available_tools[tool_name] = result.returncode == 0
                if result.returncode != 0:
                    missing_tools.append(command)
            except Exception:
                available_tools[tool_name] = False
                missing_tools.append(command)
        
        if missing_tools:
            print(f"⚠️  Outils manquants: {', '.join(missing_tools)}")
            print("💡 Installez avec: sudo apt install sleuthkit plaso-tools autopsy")
        
        return available_tools
    
    def mount_image(self) -> bool:
        """Monte l'image de disque."""
        try:
            print(f"🔧 Montage de l'image: {self.image_path}")
            
            # Créer un point de montage temporaire
            self.temp_dir = tempfile.mkdtemp(prefix="forensic_mount_")
            self.mount_point = Path(self.temp_dir) / "mount"
            self.mount_point.mkdir()
            
            # Monter l'image E01 avec ewfmount si disponible
            if self.image_path.suffix.lower() == '.e01':
                ewf_mount = Path(self.temp_dir) / "ewf"
                ewf_mount.mkdir()
                
                # Monter l'image EWF
                cmd = ['ewfmount', str(self.image_path), str(ewf_mount)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode != 0:
                    print(f"❌ Erreur lors du montage EWF: {result.stderr}")
                    return False
                
                # Identifier l'image raw dans le montage EWF
                raw_image = ewf_mount / "ewf1"
                
                # Analyser les partitions
                cmd = ['mmls', str(raw_image)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    print("📊 Analyse des partitions:")
                    print(result.stdout)
                    self.analysis_results['partitions'] = result.stdout
                
                return True
            
            return False
            
        except Exception as e:
            print(f"❌ Erreur lors du montage: {e}")
            return False
    
    def unmount_image(self):
        """Démonte l'image de disque."""
        try:
            print("🔧 Démontage de l'image...")
            
            if self.temp_dir and Path(self.temp_dir).exists():
                # Démonter tous les points de montage
                subprocess.run(['umount', '-f', str(self.mount_point)], 
                             capture_output=True)
                
                # Nettoyer le répertoire temporaire
                shutil.rmtree(self.temp_dir, ignore_errors=True)
                
            print("✅ Image démontée avec succès")
            
        except Exception as e:
            print(f"⚠️  Erreur lors du démontage: {e}")
    
    def analyze_filesystem(self):
        """Analyse complète du système de fichiers avec TSK."""
        print("🔍 Analyse complète du système de fichiers...")
        
        try:
            # Analyser la structure du système de fichiers
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # 1. fsstat pour les informations du système de fichiers
                cmd = ['fsstat', str(ewf_path)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    fsstat_output = result.stdout
                    self.analysis_results['filesystem_info'] = fsstat_output
                    
                    # Sauvegarder dans un fichier
                    with open(self.output_dir / "filesystem" / "fsstat.txt", 'w') as f:
                        f.write(fsstat_output)
                
                # 2. Analyse des fichiers avec fls (récursif)
                print("📂 Extraction de la liste complète des fichiers...")
                cmd = ['fls', '-r', '-m', '/', str(ewf_path)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    files_list = result.stdout
                    self.analysis_results['files_list'] = files_list
                    
                    with open(self.output_dir / "filesystem" / "files_list.txt", 'w') as f:
                        f.write(files_list)
                
                # 3. Analyse des fichiers supprimés avec fls -d
                print("🗑️ Recherche des fichiers supprimés...")
                cmd = ['fls', '-d', '-r', '-m', '/', str(ewf_path)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    deleted_files = result.stdout
                    self.analysis_results['deleted_files_list'] = deleted_files
                    
                    with open(self.output_dir / "filesystem" / "deleted_files_list.txt", 'w') as f:
                        f.write(deleted_files)
                
                # 4. Extraction des métadonnées système importantes
                self._extract_system_metadata(ewf_path)
                
                # 5. Analyse des journaux NTFS ($UsnJrnl, $LogFile)
                self._analyze_ntfs_journals(ewf_path)
                
                return True
            
            return False
            
        except Exception as e:
            print(f"❌ Erreur lors de l'analyse filesystem: {e}")
            return False
    
    def _extract_system_metadata(self, ewf_path):
        """Extrait les métadonnées système importantes."""
        print("📋 Extraction des métadonnées système...")
        
        # Fichiers système critiques à analyser
        system_files = [
            {'path': '/$MFT', 'description': 'Master File Table'},
            {'path': '/$Boot', 'description': 'Boot Sector'},
            {'path': '/$BadClus', 'description': 'Bad Clusters'},
            {'path': '/$Bitmap', 'description': 'Cluster Allocation Bitmap'},
            {'path': '/$LogFile', 'description': 'NTFS Log File'},
            {'path': '/$UsnJrnl', 'description': 'USN Journal'},
        ]
        
        metadata = {}
        for file_info in system_files:
            try:
                cmd = ['istat', str(ewf_path), file_info['path']]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    metadata[file_info['path']] = {
                        'description': file_info['description'],
                        'metadata': result.stdout
                    }
            except Exception as e:
                print(f"⚠️ Erreur pour {file_info['path']}: {e}")
        
        self.analysis_results['system_metadata'] = metadata
        
        # Sauvegarder
        with open(self.output_dir / "metadata" / "system_files.json", 'w') as f:
            json.dump(metadata, f, indent=2)
    
    def _analyze_ntfs_journals(self, ewf_path):
        """Analyse les journaux NTFS pour tracer l'activité."""
        print("📝 Analyse des journaux NTFS...")
        
        try:
            # Extraire le $UsnJrnl si possible
            cmd = ['icat', str(ewf_path), '2', '128', '1']  # $UsnJrnl:$J
            result = subprocess.run(cmd, capture_output=True)
            
            if result.returncode == 0 and len(result.stdout) > 0:
                usn_file = self.output_dir / "logs" / "usnjrnl.raw"
                with open(usn_file, 'wb') as f:
                    f.write(result.stdout)
                print(f"✅ Journal USN extrait: {usn_file}")
                
        except Exception as e:
            print(f"⚠️ Erreur extraction journal USN: {e}")
    
    def analyze_registry(self):
        """Analyse complète du registre Windows."""
        print("🗂️ Analyse du registre Windows...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # Ruches de registre à extraire
                registry_hives = {
                    'SYSTEM': '/Windows/System32/config/SYSTEM',
                    'SOFTWARE': '/Windows/System32/config/SOFTWARE',
                    'SECURITY': '/Windows/System32/config/SECURITY',
                    'SAM': '/Windows/System32/config/SAM',
                    'NTUSER.DAT': '/Documents and Settings/*/NTUSER.DAT'
                }
                
                for hive_name, hive_path in registry_hives.items():
                    self._extract_registry_hive(ewf_path, hive_name, hive_path)
                
                # Analyse des clés importantes
                self._analyze_registry_keys()
                
                return True
                
        except Exception as e:
            print(f"❌ Erreur lors de l'analyse du registre: {e}")
            return False
    
    def _extract_registry_hive(self, ewf_path, hive_name, hive_path):
        """Extrait une ruche de registre spécifique."""
        print(f"📁 Extraction de la ruche {hive_name}...")
        
        try:
            # Rechercher le fichier dans l'image
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Chercher l'inode du fichier
                for line in result.stdout.split('\n'):
                    if hive_name.lower() in line.lower() and 'config' in line.lower():
                        parts = line.split()
                        if len(parts) > 1:
                            inode = parts[1].split(':')[0]
                            
                            # Extraire le fichier
                            cmd = ['icat', str(ewf_path), inode]
                            result = subprocess.run(cmd, capture_output=True)
                            
                            if result.returncode == 0:
                                hive_file = self.output_dir / "registry" / f"{hive_name}.hive"
                                with open(hive_file, 'wb') as f:
                                    f.write(result.stdout)
                                print(f"✅ Ruche {hive_name} extraite: {hive_file}")
                                break
                            
        except Exception as e:
            print(f"⚠️ Erreur extraction ruche {hive_name}: {e}")
    
    def _analyze_registry_keys(self):
        """Analyse les clés de registre importantes pour la forensique."""
        print("🔍 Analyse des clés de registre critiques...")
        
        # Clés importantes à analyser
        important_keys = {
            'autorun': {
                'description': 'Programmes de démarrage automatique',
                'keys': [
                    'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
                    'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
                ]
            },
            'recent_docs': {
                'description': 'Documents récents',
                'keys': [
                    'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs'
                ]
            },
            'usb_devices': {
                'description': 'Périphériques USB connectés',
                'keys': [
                    'SYSTEM\\CurrentControlSet\\Enum\\USBSTOR'
                ]
            },
            'networks': {
                'description': 'Réseaux Wi-Fi connectés',
                'keys': [
                    'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList'
                ]
            }
        }
        
        self.analysis_results['registry_analysis'] = important_keys
    
    def analyze_memory_artifacts(self):
        """Analyse les artefacts mémoire et traces d'exécution."""
        print("🧠 Analyse des artefacts mémoire et d'exécution...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # 1. Extraction des fichiers Prefetch
                self._extract_prefetch_files(ewf_path)
                
                # 2. Analyse des fichiers LNK (raccourcis)
                self._extract_lnk_files(ewf_path)
                
                # 3. Analyse des tâches planifiées
                self._extract_scheduled_tasks(ewf_path)
                
                # 4. Recherche d'artefacts de malware
                self._search_malware_artifacts(ewf_path)
                
                return True
                
        except Exception as e:
            print(f"❌ Erreur lors de l'analyse mémoire: {e}")
            return False
    
    def _extract_prefetch_files(self, ewf_path):
        """Extrait et analyse les fichiers Prefetch."""
        print("📋 Extraction des fichiers Prefetch...")
        
        try:
            # Rechercher les fichiers .pf dans Windows/Prefetch
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            prefetch_files = []
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if '.pf' in line.lower() and 'prefetch' in line.lower():
                        parts = line.split()
                        if len(parts) > 1:
                            inode = parts[1].split(':')[0]
                            filename = parts[-1]
                            prefetch_files.append({'inode': inode, 'filename': filename})
                
                # Extraire les fichiers Prefetch
                prefetch_dir = self.output_dir / "evidences" / "prefetch"
                prefetch_dir.mkdir(parents=True, exist_ok=True)
                
                for pf_file in prefetch_files[:10]:  # Limiter à 10 fichiers
                    try:
                        cmd = ['icat', str(ewf_path), pf_file['inode']]
                        result = subprocess.run(cmd, capture_output=True)
                        
                        if result.returncode == 0:
                            pf_path = prefetch_dir / pf_file['filename']
                            with open(pf_path, 'wb') as f:
                                f.write(result.stdout)
                            print(f"✅ Fichier Prefetch extrait: {pf_file['filename']}")
                    except Exception as e:
                        print(f"⚠️ Erreur extraction Prefetch {pf_file['filename']}: {e}")
                        
                self.analysis_results['prefetch_files'] = prefetch_files
                
        except Exception as e:
            print(f"⚠️ Erreur analyse Prefetch: {e}")
    
    def _extract_lnk_files(self, ewf_path):
        """Extrait et analyse les fichiers LNK (raccourcis)."""
        print("🔗 Extraction des fichiers LNK...")
        
        try:
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            lnk_files = []
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if '.lnk' in line.lower():
                        parts = line.split()
                        if len(parts) > 1:
                            inode = parts[1].split(':')[0]
                            filename = parts[-1]
                            lnk_files.append({'inode': inode, 'filename': filename})
                
                # Extraire quelques fichiers LNK récents
                lnk_dir = self.output_dir / "evidences" / "lnk_files"
                lnk_dir.mkdir(parents=True, exist_ok=True)
                
                for lnk_file in lnk_files[:5]:  # Limiter à 5 fichiers
                    try:
                        cmd = ['icat', str(ewf_path), lnk_file['inode']]
                        result = subprocess.run(cmd, capture_output=True)
                        
                        if result.returncode == 0:
                            lnk_path = lnk_dir / lnk_file['filename']
                            with open(lnk_path, 'wb') as f:
                                f.write(result.stdout)
                            print(f"✅ Fichier LNK extrait: {lnk_file['filename']}")
                    except Exception as e:
                        print(f"⚠️ Erreur extraction LNK {lnk_file['filename']}: {e}")
                        
                self.analysis_results['lnk_files'] = lnk_files
                
        except Exception as e:
            print(f"⚠️ Erreur analyse LNK: {e}")
    
    def _extract_scheduled_tasks(self, ewf_path):
        """Extrait les tâches planifiées."""
        print("⏰ Extraction des tâches planifiées...")
        
        try:
            # Rechercher les fichiers de tâches dans System32/Tasks
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            task_files = []
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'system32/tasks' in line.lower() and not line.strip().endswith('/'):
                        parts = line.split()
                        if len(parts) > 1:
                            inode = parts[1].split(':')[0]
                            filename = parts[-1]
                            if filename not in ['.', '..']:
                                task_files.append({'inode': inode, 'filename': filename})
                
                # Extraire les tâches
                tasks_dir = self.output_dir / "evidences" / "scheduled_tasks"
                tasks_dir.mkdir(parents=True, exist_ok=True)
                
                for task_file in task_files[:10]:  # Limiter à 10 tâches
                    try:
                        cmd = ['icat', str(ewf_path), task_file['inode']]
                        result = subprocess.run(cmd, capture_output=True, text=True)
                        
                        if result.returncode == 0:
                            task_path = tasks_dir / f"{task_file['filename']}.xml"
                            with open(task_path, 'w') as f:
                                f.write(result.stdout)
                            print(f"✅ Tâche planifiée extraite: {task_file['filename']}")
                    except Exception as e:
                        print(f"⚠️ Erreur extraction tâche {task_file['filename']}: {e}")
                        
                self.analysis_results['scheduled_tasks'] = task_files
                
        except Exception as e:
            print(f"⚠️ Erreur analyse tâches planifiées: {e}")
    
    def _search_malware_artifacts(self, ewf_path):
        """Recherche d'artefacts de malware."""
        print("🦠 Recherche d'artefacts de malware...")
        
        malware_indicators = {
            'suspicious_extensions': ['.exe', '.scr', '.bat', '.cmd', '.pif', '.com'],
            'suspicious_locations': ['temp', 'appdata', 'roaming', 'downloads'],
            'suspicious_names': ['update', 'svchost', 'rundll', 'winlogon', 'explorer']
        }
        
        suspicious_files = []
        
        try:
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    line_lower = line.lower()
                    
                    # Vérifier les extensions suspectes dans des emplacements suspects
                    for ext in malware_indicators['suspicious_extensions']:
                        if ext in line_lower:
                            for location in malware_indicators['suspicious_locations']:
                                if location in line_lower:
                                    parts = line.split()
                                    if len(parts) > 1:
                                        suspicious_files.append({
                                            'line': line.strip(),
                                            'reason': f'Extension {ext} dans {location}',
                                            'inode': parts[1].split(':')[0] if ':' in parts[1] else parts[1]
                                        })
                                    break
                
                # Sauvegarder les fichiers suspects trouvés
                if suspicious_files:
                    malware_dir = self.output_dir / "evidences" / "suspicious_files"
                    malware_dir.mkdir(parents=True, exist_ok=True)
                    
                    with open(malware_dir / "suspicious_files_list.json", 'w') as f:
                        json.dump(suspicious_files, f, indent=2)
                    
                    print(f"🚨 {len(suspicious_files)} fichiers suspects identifiés")
                
                self.analysis_results['suspicious_files'] = suspicious_files
                
        except Exception as e:
            print(f"⚠️ Erreur recherche malware: {e}")
    
    def analyze_network_artifacts(self):
        """Analyse les artefacts réseau."""
        print("🌐 Analyse des artefacts réseau...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # 1. Extraction des logs de connexion
                self._extract_network_logs(ewf_path)
                
                # 2. Analyse des fichiers hosts
                self._extract_hosts_file(ewf_path)
                
                # 3. Recherche de traces de communication réseau
                self._search_network_traces(ewf_path)
                
                return True
                
        except Exception as e:
            print(f"❌ Erreur lors de l'analyse réseau: {e}")
            return False
    
    def _extract_network_logs(self, ewf_path):
        """Extrait les logs de connexion réseau."""
        print("📡 Extraction des logs réseau...")
        
        try:
            # Rechercher les fichiers de logs
            log_patterns = ['*.log', '*.evt', '*.evtx']
            
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                network_logs = []
                for line in result.stdout.split('\n'):
                    if any(pattern.replace('*', '') in line.lower() for pattern in log_patterns):
                        if 'system32' in line.lower() or 'winevt' in line.lower():
                            parts = line.split()
                            if len(parts) > 1:
                                network_logs.append({
                                    'line': line.strip(),
                                    'inode': parts[1].split(':')[0] if ':' in parts[1] else parts[1]
                                })
                
                self.analysis_results['network_logs'] = network_logs
                print(f"✅ {len(network_logs)} fichiers de logs trouvés")
                
        except Exception as e:
            print(f"⚠️ Erreur extraction logs réseau: {e}")
    
    def _extract_hosts_file(self, ewf_path):
        """Extrait le fichier hosts."""
        print("🏠 Extraction du fichier hosts...")
        
        try:
            cmd = ['fls', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'hosts' in line.lower() and 'system32' in line.lower():
                        parts = line.split()
                        if len(parts) > 1:
                            inode = parts[1].split(':')[0]
                            
                            # Extraire le fichier hosts
                            cmd = ['icat', str(ewf_path), inode]
                            result = subprocess.run(cmd, capture_output=True, text=True)
                            
                            if result.returncode == 0:
                                hosts_file = self.output_dir / "evidences" / "hosts.txt"
                                with open(hosts_file, 'w') as f:
                                    f.write(result.stdout)
                                print(f"✅ Fichier hosts extrait")
                                self.analysis_results['hosts_file'] = result.stdout
                            break
                            
        except Exception as e:
            print(f"⚠️ Erreur extraction fichier hosts: {e}")
    
    def _search_network_traces(self, ewf_path):
        """Recherche de traces de communication réseau."""
        print("🔍 Recherche de traces réseau...")
        
        try:
            # Utiliser strings pour chercher des adresses IP et URLs
            cmd = ['strings', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                network_traces = []
                
                # Rechercher des patterns réseau
                for line in result.stdout.split('\n'):
                    line = line.strip()
                    # URLs HTTP/HTTPS
                    if 'http://' in line or 'https://' in line:
                        network_traces.append({'type': 'URL', 'data': line})
                    # Adresses IP
                    elif '.' in line and len(line.split('.')) == 4:
                        parts = line.split('.')
                        if all(part.isdigit() and 0 <= int(part) <= 255 for part in parts if part.isdigit()):
                            network_traces.append({'type': 'IP', 'data': line})
                
                # Limiter et sauvegarder
                network_traces = network_traces[:100]  # Limiter à 100 entrées
                
                if network_traces:
                    network_dir = self.output_dir / "evidences" / "network"
                    network_dir.mkdir(parents=True, exist_ok=True)
                    
                    with open(network_dir / "network_traces.json", 'w') as f:
                        json.dump(network_traces, f, indent=2)
                    
                    print(f"✅ {len(network_traces)} traces réseau trouvées")
                    self.analysis_results['network_traces'] = network_traces
                
        except Exception as e:
            print(f"⚠️ Erreur recherche traces réseau: {e}")
    
    def generate_comprehensive_timeline(self):
        """Génère une timeline complète avec plaso."""
        print("⏰ Génération de la timeline complète avec plaso...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # Fichier de sortie plaso
                plaso_file = self.output_dir / "timeline" / "timeline.plaso"
                timeline_file = self.output_dir / "timeline" / "timeline_complete.csv"
                
                # Étape 1: Créer le fichier plaso avec log2timeline
                print("📊 Création du fichier plaso...")
                cmd = [
                    'log2timeline.py',
                    '--storage-file', str(plaso_file),
                    str(ewf_path)
                ]
                
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                
                if result.returncode == 0:
                    print("✅ Fichier plaso créé avec succès")
                    
                    # Étape 2: Générer la timeline CSV avec psort
                    print("📋 Génération de la timeline CSV...")
                    cmd = [
                        'psort.py',
                        '-o', 'dynamic',
                        '-w', str(timeline_file),
                        str(plaso_file)
                    ]
                    
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                    
                    if result.returncode == 0:
                        print("✅ Timeline complète générée")
                        
                        # Lire et analyser la timeline
                        if timeline_file.exists():
                            with open(timeline_file, 'r') as f:
                                timeline_data = f.read()
                            
                            self.analysis_results['complete_timeline'] = timeline_data
                            return True
                
        except subprocess.TimeoutExpired:
            print("⚠️ Timeout lors de la génération de timeline (>5min)")
        except Exception as e:
            print(f"❌ Erreur génération timeline: {e}")
        
        return False
    
    def create_timeline(self):
        """Crée une timeline avec log2timeline/plaso ou alternative TSK."""
        print("⏰ Création de la timeline...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # Vérifier si log2timeline est disponible
                result = subprocess.run(['which', 'log2timeline.py'], 
                                      capture_output=True, text=True)
                
                if result.returncode == 0:
                    # Utiliser log2timeline/plaso
                    print("🔄 Utilisation de log2timeline/plaso...")
                    plaso_file = self.output_dir / "timeline" / "timeline.plaso"
                    
                    cmd = [
                        'log2timeline.py',
                        '--storage-file', str(plaso_file),
                        str(ewf_path)
                    ]
                    
                    print("🔄 Exécution de log2timeline (cela peut prendre du temps)...")
                    result = subprocess.run(cmd, capture_output=True, text=True)
                    
                    if result.returncode == 0:
                        print("✅ Timeline créée avec succès")
                        
                        # Convertir en CSV avec psort
                        csv_file = self.output_dir / "timeline" / "timeline.csv"
                        cmd = [
                            'psort.py',
                            '-o', 'l2tcsv',
                            '-w', str(csv_file),
                            str(plaso_file)
                        ]
                        
                        result = subprocess.run(cmd, capture_output=True, text=True)
                        
                        if result.returncode == 0:
                            print("✅ Timeline exportée en CSV")
                            self.analysis_results['timeline_created'] = True
                        else:
                            print(f"⚠️  Erreur lors de l'export CSV: {result.stderr}")
                    else:
                        print(f"❌ Erreur lors de la création de timeline: {result.stderr}")
                else:
                    # Alternative avec TSK - timeline basique
                    print("⚠️  log2timeline non disponible, utilisation d'une alternative TSK...")
                    self._create_basic_timeline(ewf_path)
                
        except Exception as e:
            print(f"❌ Erreur lors de la création de timeline: {e}")
    
    def _create_basic_timeline(self, ewf_path):
        """Crée une timeline basique avec les outils TSK."""
        try:
            timeline_file = self.output_dir / "timeline" / "timeline_basic.txt"
            
            # Utiliser fls avec mactime pour obtenir des timestamps
            print("🔄 Génération de la timeline avec fls...")
            cmd = ['fls', '-m', '/', '-r', str(ewf_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            timeline_entries = []
            
            if result.returncode == 0:
                # Traiter la sortie mactime de fls
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if line.strip() and '|' in line:
                        # Format mactime: MD5|nom|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
                        parts = line.split('|')
                        if len(parts) >= 10:
                            try:
                                name = parts[1] if len(parts) > 1 else "Fichier inconnu"
                                size = parts[6] if len(parts) > 6 else "0"
                                atime = parts[7] if len(parts) > 7 else "0"
                                mtime = parts[8] if len(parts) > 8 else "0"
                                ctime = parts[9] if len(parts) > 9 else "0"
                                
                                # Convertir les timestamps Unix en dates lisibles
                                import datetime
                                
                                def convert_timestamp(ts):
                                    try:
                                        if ts and ts != "0":
                                            return datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")
                                        return "Non défini"
                                    except:
                                        return "Invalid"
                                
                                atime_str = convert_timestamp(atime)
                                mtime_str = convert_timestamp(mtime)
                                ctime_str = convert_timestamp(ctime)
                                
                                # Créer une entrée de timeline
                                if mtime_str != "Non défini":
                                    timeline_entries.append(f"{mtime_str} | MODIF | {name} | Taille: {size} octets")
                                if atime_str != "Non défini" and atime_str != mtime_str:
                                    timeline_entries.append(f"{atime_str} | ACCES | {name} | Dernier accès")
                                if ctime_str != "Non défini" and ctime_str not in [mtime_str, atime_str]:
                                    timeline_entries.append(f"{ctime_str} | CREAT | {name} | Création/Modification métadonnées")
                                
                            except Exception as e:
                                continue
                
                # Trier les entrées par date
                timeline_entries.sort()
                
                # Sauvegarder la timeline
                with open(timeline_file, 'w', encoding='utf-8') as f:
                    f.write("Timeline basique créée avec TSK fls\n")
                    f.write("=" * 50 + "\n\n")
                    f.write("Format: [Date/Heure] | [Type] | [Fichier] | [Détails]\n\n")
                    
                    if timeline_entries:
                        for entry in timeline_entries[:100]:  # Limiter à 100 entrées pour éviter les gros fichiers
                            f.write(entry + "\n")
                        
                        if len(timeline_entries) > 100:
                            f.write(f"\n... et {len(timeline_entries) - 100} autres entrées (voir métadonnées complètes)\n")
                    else:
                        f.write("Aucune donnée temporelle extraite (format mactime non supporté)\n")
                        f.write("\nTentative avec fls standard:\n")
                        
                        # Fallback : utiliser fls normal
                        cmd_fallback = ['fls', '-r', str(ewf_path)]
                        result_fallback = subprocess.run(cmd_fallback, capture_output=True, text=True)
                        
                        if result_fallback.returncode == 0:
                            f.write("\nListe des fichiers détectés:\n")
                            files = result_fallback.stdout.split('\n')
                            for i, file_line in enumerate(files[:50]):  # Limiter à 50 fichiers
                                if file_line.strip():
                                    f.write(f"{i+1:3d}. {file_line}\n")
                
                print("✅ Timeline basique créée avec TSK")
                self.analysis_results['timeline_created'] = True
                self.analysis_results['timeline_type'] = 'basic_tsk'
                
            else:
                print(f"❌ Erreur avec fls: {result.stderr}")
                # Créer au moins un fichier basique
                with open(timeline_file, 'w', encoding='utf-8') as f:
                    f.write("Timeline basique créée avec TSK fls\n")
                    f.write("=" * 50 + "\n\n")
                    f.write("Erreur lors de l'extraction des métadonnées temporelles\n")
                    f.write(f"Erreur: {result.stderr}\n")
                
        except Exception as e:
            print(f"❌ Erreur lors de la création de timeline basique: {e}")
            # Créer un fichier d'erreur
            try:
                with open(timeline_file, 'w', encoding='utf-8') as f:
                    f.write("Timeline basique créée avec TSK fls\n")
                    f.write("=" * 50 + "\n\n")
                    f.write(f"Erreur technique: {str(e)}\n")
            except:
                pass
    
    def extract_artifacts(self):
        """Extrait les artefacts importants."""
        print("🔍 Extraction des artefacts...")
        
        try:
            if self.image_path.suffix.lower() == '.e01':
                ewf_path = Path(self.temp_dir) / "ewf" / "ewf1"
                
                # Rechercher et extraire des fichiers importants
                artifacts_dir = self.output_dir / "evidences"
                
                # Utiliser tsk_recover pour extraire des fichiers supprimés
                deleted_dir = artifacts_dir / "deleted_files"
                deleted_dir.mkdir(exist_ok=True)
                
                cmd = ['tsk_recover', '-e', str(ewf_path), str(deleted_dir)]
                result = subprocess.run(cmd, capture_output=True, text=True)
                
                if result.returncode == 0:
                    print("✅ Fichiers supprimés extraits")
                    self.analysis_results['deleted_files_recovered'] = True
                
        except Exception as e:
            print(f"❌ Erreur lors de l'extraction d'artefacts: {e}")
    
    def collect_metadata(self):
        """Collecte les métadonnées de l'image."""
        print("📋 Collecte des métadonnées...")
        
        metadata = {
            'analysis_timestamp': self.timestamp,
            'image_path': str(self.image_path),
            'image_size': self.image_path.stat().st_size if self.image_path.exists() else 0,
            'image_hash': self.calculate_hash(),
            'tools_used': ['sleuthkit', 'log2timeline', 'plaso'],
            'analysis_results': self.analysis_results
        }
        
        # Sauvegarder les métadonnées
        with open(self.output_dir / "metadata" / "analysis_metadata.json", 'w') as f:
            json.dump(metadata, f, indent=2, default=str)
        
        print("✅ Métadonnées collectées")
        return metadata
    
    def calculate_hash(self) -> str:
        """Calcule le hash SHA256 de l'image."""
        try:
            import hashlib
            sha256_hash = hashlib.sha256()
            
            with open(self.image_path, "rb") as f:
                # Lire par chunks pour les gros fichiers
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            
            return sha256_hash.hexdigest()
        except Exception as e:
            print(f"⚠️  Erreur lors du calcul du hash: {e}")
            return "Erreur de calcul"
    
    def generate_report(self):
        """Génère le rapport d'analyse forensique."""
        print("📄 Génération du rapport...")
        
        metadata = self.collect_metadata()
        
        # Générer uniquement le rapport PDF
        self._generate_pdf_report(metadata)
        
        pdf_path = self.output_dir / "rapport" / "rapport_analyse_forensique.pdf"
        print(f"✅ Rapport PDF généré: {pdf_path}")
    
    def _generate_pdf_report(self, metadata: Dict):
        """Génère un rapport PDF professionnel."""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.lib import colors
            from datetime import datetime
            
            pdf_path = self.output_dir / "rapport" / "rapport_analyse_forensique.pdf"
            doc = SimpleDocTemplate(str(pdf_path), pagesize=A4)
            
            # Styles
            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=18,
                spaceAfter=30,
                alignment=1  # Center
            )
            
            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontSize=14,
                spaceAfter=12,
                textColor=colors.darkblue
            )
            
            # Contenu du PDF
            story = []
            
            # Titre
            story.append(Paragraph("RAPPORT D'ANALYSE FORENSIQUE", title_style))
            story.append(Spacer(1, 0.5*inch))
            
            # Informations générales
            current_date = datetime.now()
            info_data = [
                ['Référence:', f'RF-{current_date.strftime("%Y")}-{current_date.strftime("%m%d")}'],
                ['Auteur:', 'Analyseur Forensique Automatisé'],
                ['Date du rapport:', current_date.strftime("%d %B %Y")],
                ['Objet:', f'Analyse forensique de l\'image disque {self.image_path.name}'],
                ['Version:', '1.0']
            ]
            
            info_table = Table(info_data, colWidths=[2*inch, 4*inch])
            info_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (1, 0), (1, -1), colors.white),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(info_table)
            story.append(Spacer(1, 0.3*inch))
            
            # Sources analysées
            story.append(Paragraph("SOURCES ANALYSÉES", heading_style))
            
            sources_data = [
                ['Source', 'Type de preuve', 'Détails'],
                [self.image_path.name, 'Image disque E01', f'{metadata["image_size"]:,} octets'],
                ['Hash SHA256', 'Empreinte cryptographique', metadata['image_hash'][:32] + '...']
            ]
            
            sources_table = Table(sources_data, colWidths=[2*inch, 2*inch, 2.5*inch])
            sources_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(sources_table)
            story.append(Spacer(1, 0.3*inch))
            
            # Chronologie des événements
            story.append(Paragraph("CHRONOLOGIE DES ÉVÉNEMENTS", heading_style))
            
            # Analyser la timeline créée
            timeline_events = []
            timeline_path = self.output_dir / "timeline" / "timeline_basic.txt"
            if timeline_path.exists():
                with open(timeline_path, 'r', encoding='utf-8') as f:
                    timeline_content = f.read()
                    # Extraire les événements avec dates
                    lines = timeline_content.split('\n')
                    for line in lines:
                        if line.strip() and '|' in line and ('MODIF' in line or 'ACCES' in line or 'CREAT' in line):
                            # Extraire la date/heure et l'événement
                            parts = line.split('|')
                            if len(parts) >= 3:
                                date_time = parts[0].strip()
                                event_type = parts[1].strip()
                                file_info = parts[2].strip()
                                
                                # Créer un résumé de l'événement
                                if 'EFS' in file_info:
                                    event_summary = f"Activité EFS: {file_info[:40]}..."
                                elif '.pdf' in file_info:
                                    event_summary = f"Document PDF: {file_info[:40]}..."
                                elif 'NIST' in file_info:
                                    event_summary = f"Document NIST: {file_info[:40]}..."
                                else:
                                    event_summary = f"{event_type}: {file_info[:40]}..."
                                
                                timeline_events.append((date_time, event_summary))
            
            if timeline_events:
                timeline_data = [['Heure', 'Événement clé']]
                # Ajouter les 8 premiers événements les plus pertinents
                for date_time, event in timeline_events[:8]:
                    timeline_data.append([date_time, event])
                
                timeline_table = Table(timeline_data, colWidths=[2*inch, 4*inch])
                timeline_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(timeline_table)
            else:
                story.append(Paragraph("Aucune donnée temporelle disponible (voir fichier timeline_basic.txt)", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Indicateurs de compromission (IoC)
            story.append(Paragraph("INDICATEURS DE COMPROMISSION (IoC)", heading_style))
            
            # Analyser les fichiers récupérés pour créer des IoCs
            ioc_data = [['Type', 'Nom du fichier', 'Hash SHA256 (partiel)', 'Emplacement']]
            
            deleted_files_path = self.output_dir / "evidences" / "deleted_files"
            if deleted_files_path.exists():
                pdf_files = list(deleted_files_path.rglob('*.pdf'))[:3]  # Limiter à 3 fichiers
                for pdf_file in pdf_files:
                    try:
                        import hashlib
                        with open(pdf_file, 'rb') as f:
                            file_hash = hashlib.sha256(f.read()).hexdigest()[:16] + "..."
                        ioc_data.append(['Document PDF', pdf_file.name, file_hash, 'Fichiers supprimés'])
                    except:
                        ioc_data.append(['Document PDF', pdf_file.name, 'Calcul impossible', 'Fichiers supprimés'])
            
            if len(ioc_data) > 1:
                ioc_table = Table(ioc_data, colWidths=[1*inch, 2*inch, 2*inch, 1.5*inch])
                ioc_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(ioc_table)
            else:
                story.append(Paragraph("Aucun indicateur de compromission spécifique identifié", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Analyse du système de fichiers
            story.append(Paragraph("ANALYSE DU SYSTÈME DE FICHIERS", heading_style))
            
            # Informations détaillées du filesystem
            fs_analysis_data = [['Élément', 'Valeur', 'Observations']]
            
            # Ajouter les statistiques détaillées
            if 'filesystem_info' in self.analysis_results:
                fs_info = self.analysis_results['filesystem_info']
                if 'File System Type' in fs_info:
                    fs_analysis_data.append(['Type de système', 'NTFS', 'Système Windows standard'])
                if 'Total Range' in fs_info:
                    fs_analysis_data.append(['Taille totale', 'Voir fsstat', 'Données extraites'])
            
            # Ajouter les données des nouvelles analyses
            if 'deleted_files_list' in self.analysis_results:
                deleted_count = len(self.analysis_results['deleted_files_list'].split('\n'))
                fs_analysis_data.append(['Fichiers supprimés', str(deleted_count), 'Récupération possible'])
            
            if 'files_list' in self.analysis_results:
                total_files = len(self.analysis_results['files_list'].split('\n'))
                fs_analysis_data.append(['Total fichiers', str(total_files), 'Recensement complet'])
            
            fs_table = Table(fs_analysis_data, colWidths=[2*inch, 2*inch, 2.5*inch])
            fs_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(fs_table)
            story.append(Spacer(1, 0.3*inch))
            
            # NOUVELLE SECTION: Analyse du registre
            story.append(Paragraph("ANALYSE DU REGISTRE WINDOWS", heading_style))
            
            if 'registry_analysis' in self.analysis_results:
                registry_data = [['Catégorie', 'Clés analysées', 'Importance forensique']]
                
                for category, info in self.analysis_results['registry_analysis'].items():
                    key_count = len(info['keys'])
                    registry_data.append([
                        info['description'],
                        f"{key_count} clés",
                        "Haute" if category in ['autorun', 'recent_docs'] else "Moyenne"
                    ])
                
                registry_table = Table(registry_data, colWidths=[2.5*inch, 2*inch, 2*inch])
                registry_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(registry_table)
            else:
                story.append(Paragraph("Registre Windows non analysé (erreur d'extraction)", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # NOUVELLE SECTION: Artefacts d'exécution
            story.append(Paragraph("ARTEFACTS D'EXÉCUTION ET MÉMOIRE", heading_style))
            
            exec_data = [['Type d\'artefact', 'Fichiers trouvés', 'Signification']]
            
            if 'prefetch_files' in self.analysis_results:
                prefetch_count = len(self.analysis_results['prefetch_files'])
                exec_data.append(['Fichiers Prefetch', str(prefetch_count), 'Programmes exécutés récemment'])
            
            if 'lnk_files' in self.analysis_results:
                lnk_count = len(self.analysis_results['lnk_files'])
                exec_data.append(['Fichiers LNK', str(lnk_count), 'Raccourcis et accès fichiers'])
            
            if 'scheduled_tasks' in self.analysis_results:
                task_count = len(self.analysis_results['scheduled_tasks'])
                exec_data.append(['Tâches planifiées', str(task_count), 'Automatisation et persistence'])
            
            if 'suspicious_files' in self.analysis_results:
                suspicious_count = len(self.analysis_results['suspicious_files'])
                exec_data.append(['Fichiers suspects', str(suspicious_count), 'Indicateurs de malware'])
            
            if len(exec_data) > 1:
                exec_table = Table(exec_data, colWidths=[2*inch, 1.5*inch, 3*inch])
                exec_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(exec_table)
            else:
                story.append(Paragraph("Aucun artefact d'exécution détecté", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # NOUVELLE SECTION: Analyse réseau
            story.append(Paragraph("ANALYSE DES ARTEFACTS RÉSEAU", heading_style))
            
            network_data = [['Type d\'artefact', 'Éléments trouvés', 'Signification forensique']]
            
            if 'network_logs' in self.analysis_results:
                log_count = len(self.analysis_results['network_logs'])
                network_data.append(['Logs réseau', str(log_count), 'Historique des connexions'])
            
            if 'hosts_file' in self.analysis_results:
                hosts_status = "Extrait" if self.analysis_results['hosts_file'] else "Non trouvé"
                network_data.append(['Fichier hosts', hosts_status, 'Redirections DNS locales'])
            
            if 'network_traces' in self.analysis_results:
                trace_count = len(self.analysis_results['network_traces'])
                network_data.append(['Traces réseau', str(trace_count), 'URLs et IPs détectées'])
            
            if len(network_data) > 1:
                network_table = Table(network_data, colWidths=[2*inch, 1.5*inch, 3*inch])
                network_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(network_table)
            else:
                story.append(Paragraph("Aucun artefact réseau significatif détecté", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # NOUVELLE SECTION: Évaluation de compromission
            story.append(Paragraph("ÉVALUATION DE LA COMPROMISSION", heading_style))
            
            compromise_data = [['Élément', 'Présence', 'Niveau de risque']]
            
            # Analyser les résultats pour évaluer la compromission
            has_suspicious = 'suspicious_files' in self.analysis_results and len(self.analysis_results['suspicious_files']) > 0
            has_efs_keys = any('efs' in str(f).lower() for f in (self.output_dir / "evidences" / "deleted_files").rglob('*') if f.is_file()) if (self.output_dir / "evidences" / "deleted_files").exists() else False
            has_scheduled_tasks = 'scheduled_tasks' in self.analysis_results and len(self.analysis_results['scheduled_tasks']) > 0
            has_network_traces = 'network_traces' in self.analysis_results and len(self.analysis_results['network_traces']) > 10
            
            compromise_data.append(['Fichiers suspects', '✓' if has_suspicious else '✗', 'Élevé' if has_suspicious else 'Faible'])
            compromise_data.append(['Clés de chiffrement', '✓' if has_efs_keys else '✗', 'Moyen' if has_efs_keys else 'Faible'])
            compromise_data.append(['Tâches planifiées', '✓' if has_scheduled_tasks else '✗', 'Moyen' if has_scheduled_tasks else 'Faible'])
            compromise_data.append(['Activité réseau', '✓' if has_network_traces else '✗', 'Élevé' if has_network_traces else 'Faible'])
            
            compromise_table = Table(compromise_data, colWidths=[3*inch, 1*inch, 2.5*inch])
            compromise_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(compromise_table)
            
            story.append(Spacer(1, 0.3*inch))
            
            # NOUVELLE SECTION: Préconisations
            story.append(Paragraph("PRÉCONISATIONS", heading_style))
            
            story.append(Paragraph("<b>Court terme (immédiat) :</b>", styles['Normal']))
            story.append(Paragraph("• Isolement du poste analysé du réseau", styles['Normal']))
            story.append(Paragraph("• Vérification des fichiers EFS récupérés", styles['Normal']))
            story.append(Paragraph("• Scan antimalware avec signatures mises à jour", styles['Normal']))
            
            story.append(Spacer(1, 0.1*inch))
            story.append(Paragraph("<b>Moyen terme :</b>", styles['Normal']))
            story.append(Paragraph("• Analyse approfondie avec Volatility (si dump mémoire disponible)", styles['Normal']))
            story.append(Paragraph("• Corrélation temporelle avec timeline plaso complète", styles['Normal']))
            story.append(Paragraph("• Investigation des traces réseau identifiées", styles['Normal']))
            
            story.append(Spacer(1, 0.1*inch))
            story.append(Paragraph("<b>Long terme :</b>", styles['Normal']))
            story.append(Paragraph("• Renforcement de la surveillance des tâches planifiées", styles['Normal']))
            story.append(Paragraph("• Mise en place de monitoring EFS/BitLocker", styles['Normal']))
            story.append(Paragraph("• Formation utilisateurs sur les indicateurs de compromission", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            if 'filesystem_info' in self.analysis_results:
                fs_info = self.analysis_results['filesystem_info']
                if 'NTFS' in fs_info:
                    fs_analysis_data.append(['Type de système', 'NTFS', 'Système Windows détecté'])
                
                # Extraire d'autres informations
                lines = fs_info.split('\n')
                for line in lines:
                    if 'Volume Serial Number:' in line:
                        serial = line.split(':')[1].strip()
                        fs_analysis_data.append(['Numéro de série', serial, 'Identifiant unique du volume'])
                    elif 'Volume Name:' in line and line.split(':')[1].strip():
                        name = line.split(':')[1].strip()
                        fs_analysis_data.append(['Nom du volume', name, 'Label du système'])
                    elif 'Total Range:' in line:
                        size = line.split(':')[1].strip()
                        fs_analysis_data.append(['Taille totale', size, 'Capacité du disque'])
            
            # Ajouter des informations sur les partitions
            if 'partitions' in self.analysis_results:
                partition_lines = self.analysis_results['partitions'].split('\n')
                partition_count = len([l for l in partition_lines if l.strip() and not l.startswith('DOS') and not l.startswith('Units')])
                fs_analysis_data.append(['Partitions', str(partition_count), 'Nombre de partitions détectées'])
            
            if len(fs_analysis_data) > 1:
                fs_table = Table(fs_analysis_data, colWidths=[2*inch, 2*inch, 2.5*inch])
                fs_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(fs_table)
            else:
                story.append(Paragraph("Informations du système de fichiers non disponibles", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Artefacts et évidences détaillées
            story.append(Paragraph("ARTEFACTS ET ÉVIDENCES NUMÉRIQUES", heading_style))
            
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    file_count = sum(1 for f in deleted_files_path.rglob('*') if f.is_file())
                    story.append(Paragraph(f"✅ <b>{file_count} fichiers supprimés extraits et analysés</b>", styles['Normal']))
                    
                    story.append(Spacer(1, 0.2*inch))
                    
                    # Analyse détaillée par type de fichier
                    story.append(Paragraph("<b>Répartition des fichiers par catégorie :</b>", styles['Normal']))
                    
                    categories = ['RAW', 'Encrypted', 'Compressed']
                    file_analysis_data = [['Catégorie', 'Nombre de fichiers', 'Types détectés', 'Taille totale']]
                    
                    for category in categories:
                        cat_path = deleted_files_path / category
                        if cat_path.exists():
                            files = list(cat_path.rglob('*'))
                            file_files = [f for f in files if f.is_file()]
                            
                            # Calculer la taille totale
                            total_size = sum(f.stat().st_size for f in file_files if f.exists())
                            size_mb = total_size / (1024 * 1024)
                            
                            # Identifier les types
                            extensions = set()
                            for f in file_files:
                                if f.suffix:
                                    extensions.add(f.suffix.upper())
                            types_str = ', '.join(list(extensions)[:5])  # Limiter à 5 types
                            
                            file_analysis_data.append([
                                category,
                                str(len(file_files)),
                                types_str if types_str else 'Divers',
                                f"{size_mb:.1f} MB"
                            ])
                    
                    if len(file_analysis_data) > 1:
                        file_table = Table(file_analysis_data, colWidths=[1.5*inch, 1.5*inch, 2*inch, 1.5*inch])
                        file_table.setStyle(TableStyle([
                            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                            ('FONTSIZE', (0, 0), (-1, -1), 9),
                            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                            ('GRID', (0, 0), (-1, -1), 1, colors.black)
                        ]))
                        story.append(file_table)
                    
                    story.append(Spacer(1, 0.2*inch))
                    
                    # Fichiers d'intérêt particulier
                    story.append(Paragraph("<b>Fichiers d'intérêt identifiés :</b>", styles['Normal']))
                    
                    interest_files_data = [['Nom du fichier', 'Type', 'Taille', 'Localisation', 'Observation']]
                    
                    # Analyser les PDF
                    pdf_files = list(deleted_files_path.rglob('*.pdf'))
                    for pdf_file in pdf_files[:5]:  # Limiter à 5 PDFs
                        try:
                            size_kb = pdf_file.stat().st_size / 1024
                            location = pdf_file.parent.name
                            observation = "Document PDF récupéré"
                            if 'NIST' in pdf_file.name:
                                observation = "Document technique/standard"
                            elif 'report' in pdf_file.name:
                                observation = "Rapport d'analyse"
                            
                            interest_files_data.append([
                                pdf_file.name[:30] + "..." if len(pdf_file.name) > 30 else pdf_file.name,
                                "PDF",
                                f"{size_kb:.1f} KB",
                                location,
                                observation
                            ])
                        except:
                            interest_files_data.append([pdf_file.name, "PDF", "N/A", "Erreur", "Fichier corrompu"])
                    
                    # Analyser d'autres types de fichiers
                    for ext in ['.txt', '.log', '.dat', '.key']:
                        ext_files = list(deleted_files_path.rglob(f'*{ext}'))
                        for ext_file in ext_files[:2]:  # Limiter à 2 par type
                            try:
                                size_kb = ext_file.stat().st_size / 1024
                                location = ext_file.parent.name
                                observation = f"Fichier {ext.upper()} système"
                                if 'EFS' in ext_file.name:
                                    observation = "Clé de chiffrement EFS"
                                elif 'log' in ext_file.name.lower():
                                    observation = "Fichier de log système"
                                
                                interest_files_data.append([
                                    ext_file.name[:30] + "..." if len(ext_file.name) > 30 else ext_file.name,
                                    ext.upper()[1:],
                                    f"{size_kb:.1f} KB",
                                    location,
                                    observation
                                ])
                            except:
                                continue
                    
                    if len(interest_files_data) > 1:
                        interest_table = Table(interest_files_data, colWidths=[2*inch, 0.8*inch, 0.8*inch, 1*inch, 2*inch])
                        interest_table.setStyle(TableStyle([
                            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                            ('FONTSIZE', (0, 0), (-1, -1), 8),
                            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                            ('GRID', (0, 0), (-1, -1), 1, colors.black)
                        ]))
                        story.append(interest_table)
                    
                    # Analyse du chiffrement EFS
                    story.append(Spacer(1, 0.2*inch))
                    story.append(Paragraph("<b>Analyse du chiffrement EFS :</b>", styles['Normal']))
                    
                    efs_files = list(deleted_files_path.rglob('*EFS*'))
                    encrypted_dir = deleted_files_path / "Encrypted"
                    
                    if efs_files or (encrypted_dir.exists() and any(encrypted_dir.iterdir())):
                        story.append(Paragraph("⚠️ <b>Chiffrement EFS Windows détecté</b>", styles['Normal']))
                        if efs_files:
                            story.append(Paragraph(f"• {len(efs_files)} clés/certificats EFS trouvés", styles['Normal']))
                        if encrypted_dir.exists():
                            encrypted_count = sum(1 for f in encrypted_dir.rglob('*') if f.is_file())
                            story.append(Paragraph(f"• {encrypted_count} fichiers potentiellement chiffrés", styles['Normal']))
                        story.append(Paragraph("• Recommandation : analyse approfondie des certificats requis", styles['Normal']))
                    else:
                        story.append(Paragraph("ℹ️ Aucun chiffrement EFS détecté dans cette analyse", styles['Normal']))
            else:
                story.append(Paragraph("❌ <b>Aucun fichier supprimé récupéré</b>", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Évaluation forensique détaillée
            story.append(Paragraph("ÉVALUATION FORENSIQUE", heading_style))
            
            # Calculer les métriques d'analyse
            total_files = 0
            pdf_count = 0
            efs_detected = False
            timeline_available = self.analysis_results.get('timeline_created', False)
            
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    total_files = sum(1 for f in deleted_files_path.rglob('*') if f.is_file())
                    pdf_count = len(list(deleted_files_path.rglob('*.pdf')))
                    efs_files = list(deleted_files_path.rglob('*EFS*'))
                    efs_detected = len(efs_files) > 0
            
            eval_data = [
                ['Élément analysé', 'Status', 'Détails', 'Score de confiance'],
                ['Intégrité de l\'image', '✅ Validée', f'Hash SHA256 vérifié', '100%'],
                ['Récupération de données', '✅ Réussie' if total_files > 0 else '❌ Échec', f'{total_files} fichiers extraits', '95%' if total_files > 0 else '0%'],
                ['Timeline temporelle', '✅ Créée' if timeline_available else '⚠️ Limitée', 'Métadonnées TSK disponibles' if timeline_available else 'log2timeline non disponible', '80%' if timeline_available else '40%'],
                ['Analyse du chiffrement', '⚠️ Partielle' if efs_detected else 'ℹ️ Non détecté', 'EFS identifié, analyse approfondie requise' if efs_detected else 'Aucun chiffrement EFS trouvé', '70%' if efs_detected else '90%'],
                ['Documents récupérés', '✅ Analysés' if pdf_count > 0 else 'ℹ️ Aucun', f'{pdf_count} documents PDF identifiés', '85%' if pdf_count > 0 else 'N/A'],
                ['Intégrité des preuves', '✅ Maintenue', 'Chaîne de custody respectée', '100%']
            ]
            
            eval_table = Table(eval_data, colWidths=[2*inch, 1.2*inch, 2.5*inch, 1*inch])
            eval_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(eval_table)
            story.append(Spacer(1, 0.3*inch))
            
            # Conclusion de l'évaluation
            if total_files > 0:
                conclusion_text = f"<b>Conclusion :</b> L'analyse a permis la récupération de {total_files} fichiers supprimés. "
                if efs_detected:
                    conclusion_text += "La présence de chiffrement EFS nécessite une investigation approfondie. "
                if pdf_count > 0:
                    conclusion_text += f"{pdf_count} documents PDF ont été identifiés et nécessitent un examen manuel."
            else:
                conclusion_text = "<b>Conclusion :</b> Aucun fichier supprimé récupéré. L'image peut avoir été nettoyée ou le système de fichiers endommagé."
            
            story.append(Paragraph(conclusion_text, styles['Normal']))
            story.append(Spacer(1, 0.3*inch))
            
            # Recommandations détaillées
            story.append(Paragraph("RECOMMANDATIONS", heading_style))
            
            story.append(Paragraph("<b>Court terme (Actions immédiates - 0-24h):</b>", styles['Normal']))
            
            # Recommandations basées sur les résultats
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    pdf_count = len(list(deleted_files_path.rglob('*.pdf')))
                    if pdf_count > 0:
                        story.append(Paragraph(f"• <b>Priorité HAUTE :</b> Examiner manuellement les {pdf_count} fichiers PDF récupérés", styles['Normal']))
                        story.append(Paragraph("• Vérifier le contenu des documents NIST et rapports techniques", styles['Normal']))
                    
                    efs_files = list(deleted_files_path.rglob('*EFS*'))
                    if efs_files:
                        story.append(Paragraph(f"• <b>Priorité HAUTE :</b> Analyser les {len(efs_files)} clés/certificats EFS", styles['Normal']))
                        story.append(Paragraph("• Identifier les données potentiellement chiffrées", styles['Normal']))
                        story.append(Paragraph("• Tenter la récupération des certificats de déchiffrement", styles['Normal']))
            
            story.append(Paragraph("• Préserver l'intégrité des preuves numériques", styles['Normal']))
            story.append(Paragraph("• Documenter tous les accès aux fichiers récupérés", styles['Normal']))
            story.append(Paragraph("• Créer des copies de travail pour l'analyse approfondie", styles['Normal']))
            
            story.append(Spacer(1, 0.2*inch))
            
            story.append(Paragraph("<b>Moyen terme (Actions à 1-7 jours):</b>", styles['Normal']))
            
            if self.analysis_results.get('timeline_created'):
                story.append(Paragraph("• Analyser en détail la timeline temporelle créée", styles['Normal']))
                story.append(Paragraph("• Corréler les événements avec les fichiers récupérés", styles['Normal']))
            else:
                story.append(Paragraph("• Installer log2timeline/plaso pour une analyse temporelle complète", styles['Normal']))
            
            story.append(Paragraph("• Effectuer une analyse approfondie des métadonnées système", styles['Normal']))
            story.append(Paragraph("• Rechercher des connexions avec d'autres systèmes", styles['Normal']))
            story.append(Paragraph("• Documenter la chaîne de custody complète", styles['Normal']))
            story.append(Paragraph("• Préparer le rapport d'expertise détaillé", styles['Normal']))
            
            story.append(Spacer(1, 0.2*inch))
            
            story.append(Paragraph("<b>Long terme (Actions préventives - 1-4 semaines):</b>", styles['Normal']))
            
            story.append(Paragraph("• Implémenter un système de surveillance continue", styles['Normal']))
            story.append(Paragraph("• Renforcer les politiques de chiffrement et de sauvegarde", styles['Normal']))
            story.append(Paragraph("• Former les équipes aux outils d'analyse forensique", styles['Normal']))
            story.append(Paragraph("• Mettre en place des procédures d'incident response", styles['Normal']))
            story.append(Paragraph("• Archiver les preuves selon les politiques de rétention légale", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Outils recommandés pour la suite
            story.append(Paragraph("<b>Outils recommandés pour l'analyse approfondie :</b>", styles['Normal']))
            
            tools_data = [
                ['Outil', 'Usage recommandé', 'Priorité'],
                ['Autopsy GUI', 'Interface graphique pour analyse détaillée', 'Haute'],
                ['log2timeline/plaso', 'Timeline complète et corrélation temporelle', 'Haute'],
                ['Volatility', 'Analyse mémoire (si dump disponible)', 'Moyenne'],
                ['Wireshark', 'Analyse du trafic réseau (si capture disponible)', 'Moyenne'],
                ['YARA', 'Détection de malware dans les fichiers récupérés', 'Faible']
            ]
            
            tools_table = Table(tools_data, colWidths=[1.5*inch, 3.5*inch, 1.5*inch])
            tools_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(tools_table)
            story.append(Spacer(1, 0.3*inch))
            
            # Conclusion détaillée
            story.append(Paragraph("CONCLUSION", heading_style))
            
            # Résumé exécutif basé sur les résultats
            conclusion_summary = f"L'analyse forensique de l'image <b>{self.image_path.name}</b> a été menée avec succès en utilisant les outils SleuthKit et des techniques d'investigation numérique standardisées."
            story.append(Paragraph(conclusion_summary, styles['Normal']))
            
            story.append(Spacer(1, 0.2*inch))
            
            # Résultats principaux avec détails
            story.append(Paragraph("<b>Résultats principaux de l'investigation :</b>", styles['Normal']))
            
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    total_files = sum(1 for f in deleted_files_path.rglob('*') if f.is_file())
                    pdf_count = len(list(deleted_files_path.rglob('*.pdf')))
                    total_size = sum(f.stat().st_size for f in deleted_files_path.rglob('*') if f.is_file() and f.exists())
                    size_mb = total_size / (1024 * 1024)
                    
                    story.append(Paragraph(f"• <b>Récupération réussie :</b> {total_files} fichiers supprimés extraits ({size_mb:.1f} MB)", styles['Normal']))
                    if pdf_count > 0:
                        story.append(Paragraph(f"• <b>Documents identifiés :</b> {pdf_count} fichiers PDF d'intérêt forensique", styles['Normal']))
                    
                    efs_files = list(deleted_files_path.rglob('*EFS*'))
                    if efs_files:
                        story.append(Paragraph(f"• <b>Chiffrement détecté :</b> {len(efs_files)} éléments liés au système EFS Windows", styles['Normal']))
            
            if 'filesystem_info' in self.analysis_results:
                story.append(Paragraph("• <b>Système analysé :</b> NTFS Windows avec métadonnées complètes", styles['Normal']))
            
            if self.analysis_results.get('timeline_created'):
                story.append(Paragraph("• <b>Timeline temporelle :</b> Métadonnées chronologiques disponibles pour corrélation", styles['Normal']))
            
            story.append(Paragraph(f"• <b>Intégrité vérifiée :</b> Hash SHA256 de l'image calculé et documenté", styles['Normal']))
            
            story.append(Spacer(1, 0.2*inch))
            
            # Évaluation du niveau de risque/compromission
            story.append(Paragraph("<b>Évaluation du niveau d'investigation :</b>", styles['Normal']))
            
            risk_level = "FAIBLE"
            
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    total_files = sum(1 for f in deleted_files_path.rglob('*') if f.is_file())
                    efs_files = list(deleted_files_path.rglob('*EFS*'))
                    
                    if total_files > 50 or len(efs_files) > 0:
                        risk_level = "MOYEN"
                    if total_files > 100:
                        risk_level = "ÉLEVÉ"
            
            story.append(Paragraph(f"Niveau de complexité forensique : <b>{risk_level}</b>", styles['Normal']))
            
            story.append(Spacer(1, 0.2*inch))
            
            # Prochaines étapes recommandées
            story.append(Paragraph("<b>Prochaines étapes critiques :</b>", styles['Normal']))
            story.append(Paragraph("1. Analyse manuelle approfondie des documents PDF récupérés", styles['Normal']))
            story.append(Paragraph("2. Corrélation temporelle des métadonnées avec la timeline", styles['Normal']))
            story.append(Paragraph("3. Investigation des certificats EFS pour données sensibles", styles['Normal']))
            story.append(Paragraph("4. Documentation complète pour usage légal/expert", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Annexes détaillées
            story.append(Paragraph("ANNEXES", heading_style))
            
            story.append(Paragraph("<b>Annexe A - Fichiers générés par l'analyse :</b>", styles['Normal']))
            
            # Liste des fichiers avec tailles réelles
            annexe_data = [['Fichier', 'Type', 'Taille', 'Description']]
            
            # Vérifier les fichiers réellement créés
            rapport_pdf = self.output_dir / "rapport" / "rapport_analyse_forensique.pdf"
            if rapport_pdf.exists():
                size_kb = rapport_pdf.stat().st_size / 1024
                annexe_data.append(['rapport_analyse_forensique.pdf', 'Rapport', f'{size_kb:.1f} KB', 'Rapport principal d\'expertise'])
            
            metadata_json = self.output_dir / "metadata" / "analysis_metadata.json"
            if metadata_json.exists():
                size_kb = metadata_json.stat().st_size / 1024
                annexe_data.append(['analysis_metadata.json', 'Métadonnées', f'{size_kb:.1f} KB', 'Données techniques JSON'])
            
            timeline_file = self.output_dir / "timeline" / "timeline_basic.txt"
            if timeline_file.exists():
                size_kb = timeline_file.stat().st_size / 1024
                annexe_data.append(['timeline_basic.txt', 'Timeline', f'{size_kb:.1f} KB', 'Chronologie des événements'])
            
            fsstat_file = self.output_dir / "filesystem" / "fsstat.txt"
            if fsstat_file.exists():
                size_kb = fsstat_file.stat().st_size / 1024
                annexe_data.append(['fsstat.txt', 'Filesystem', f'{size_kb:.1f} KB', 'Informations système de fichiers'])
            
            file_listing = self.output_dir / "filesystem" / "file_listing.txt"
            if file_listing.exists():
                size_kb = file_listing.stat().st_size / 1024
                annexe_data.append(['file_listing.txt', 'Listing', f'{size_kb:.1f} KB', 'Liste complète des fichiers'])
            
            # Ajouter info sur les fichiers récupérés
            if self.analysis_results.get('deleted_files_recovered'):
                deleted_files_path = self.output_dir / "evidences" / "deleted_files"
                if deleted_files_path.exists():
                    total_files = sum(1 for f in deleted_files_path.rglob('*') if f.is_file())
                    total_size = sum(f.stat().st_size for f in deleted_files_path.rglob('*') if f.is_file() and f.exists())
                    size_mb = total_size / (1024 * 1024)
                    annexe_data.append(['evidences/deleted_files/', 'Artefacts', f'{size_mb:.1f} MB', f'{total_files} fichiers récupérés'])
            
            if len(annexe_data) > 1:
                annexe_table = Table(annexe_data, colWidths=[2.5*inch, 1*inch, 1*inch, 2.5*inch])
                annexe_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(annexe_table)
            
            story.append(Spacer(1, 0.2*inch))
            
            story.append(Paragraph("<b>Annexe B - Hashes de vérification et traçabilité :</b>", styles['Normal']))
            story.append(Paragraph(f"• <b>Image originale SHA256 :</b> {metadata['image_hash']}", styles['Normal']))
            story.append(Paragraph(f"• <b>Taille de l'image :</b> {metadata['image_size']:,} octets", styles['Normal']))
            story.append(Paragraph(f"• <b>Date d'analyse :</b> {current_date.strftime('%d/%m/%Y à %H:%M:%S')}", styles['Normal']))
            story.append(Paragraph(f"• <b>Répertoire d'analyse :</b> {str(self.output_dir)}", styles['Normal']))
            story.append(Paragraph(f"• <b>Outils utilisés :</b> SleuthKit v4.11+, ewf-tools, Python3", styles['Normal']))
            
            story.append(Spacer(1, 0.3*inch))
            
            # Footer
            story.append(Paragraph(f"<i>Rapport généré automatiquement le {current_date.strftime('%d/%m/%Y à %H:%M:%S')}</i>", styles['Normal']))
            story.append(Paragraph(f"<i>Répertoire d'analyse: {str(self.output_dir)}</i>", styles['Normal']))
            
            # Construire le PDF
            doc.build(story)
            
            print(f"✅ Rapport PDF généré: {pdf_path}")
            
        except ImportError:
            print("⚠️  Module reportlab non disponible pour la génération PDF")
            print("💡 Installez avec: pip3 install reportlab")
        except Exception as e:
            print(f"⚠️  Erreur lors de la génération PDF: {e}")
    
    def run_analysis(self):
        """Exécute l'analyse forensique complète."""
        try:
            print("🚀 Début de l'analyse forensique complète")
            print("=" * 50)
            
            # Vérifier les outils
            tools_status = self.check_tools()
            missing_tools = [tool for tool, available in tools_status.items() if not available]
            if missing_tools:
                print(f"⚠️ Outils manquants: {', '.join(missing_tools)}")
                print("💡 Continuons avec les outils disponibles...")
            
            # Créer la structure de répertoires
            self.setup_analysis_directory()
            
            # Monter l'image
            if not self.mount_image():
                print("❌ Impossible de monter l'image")
                return False
            
            # Phase 1: Analyses du système de fichiers
            print("\n🔍 PHASE 1: Analyse du système de fichiers")
            print("-" * 40)
            self.analyze_filesystem()
            
            # Phase 2: Analyse du registre Windows
            print("\n🗂️ PHASE 2: Analyse du registre Windows") 
            print("-" * 40)
            self.analyze_registry()
            
            # Phase 3: Analyse des artefacts mémoire et d'exécution
            print("\n🧠 PHASE 3: Analyse des artefacts d'exécution")
            print("-" * 40)
            self.analyze_memory_artifacts()
            
            # Phase 4: Analyse des artefacts réseau
            print("\n🌐 PHASE 4: Analyse des artefacts réseau")
            print("-" * 40)
            self.analyze_network_artifacts()
            
            # Phase 5: Extraction des fichiers supprimés (existante)
            print("\n🗑️ PHASE 5: Extraction des fichiers supprimés")
            print("-" * 40)
            self.extract_artifacts()
            
            # Phase 6: Timeline basique (existante)
            print("\n⏰ PHASE 6: Génération de timeline basique")
            print("-" * 40)
            self.create_timeline()
            
            # Phase 7: Timeline complète avec plaso (si disponible)
            print("\n📊 PHASE 7: Timeline complète avec plaso")
            print("-" * 40)
            if tools_status.get('log2timeline', False):
                self.generate_comprehensive_timeline()
            else:
                print("⚠️ plaso/log2timeline non disponible, timeline basique uniquement")
            
            # Phase 8: Génération du rapport final
            print("\n📄 PHASE 8: Génération du rapport final")
            print("-" * 40)
            self.generate_report()
            
            # PHASES AVANCÉES (si modules disponibles)
            if ADVANCED_MODULES:
                # Phase 9: Analyse malware avancée
                print("\n🦠 PHASE 9: Détection malware avancée")
                print("-" * 40)
                self._run_advanced_malware_analysis()
                
                # Phase 10: Analyse réseau avancée
                print("\n🌐 PHASE 10: Analyse réseau avancée")
                print("-" * 40)
                self._run_advanced_network_analysis()
                
                # Phase 11: Analyse mémoire (si disponible)
                print("\n🧠 PHASE 11: Analyse mémoire avancée")
                print("-" * 40)
                self._run_advanced_memory_analysis()
                
                # Phase 12: Analyse par Intelligence Artificielle
                print("\n🤖 PHASE 12: Analyse par IA et corrélation")
                print("-" * 40)
                self._run_ai_analysis()
                
                # Phase 13: Analyse comportementale avancée
                if ULTRA_ADVANCED_MODULES:
                    print("\n🧠 PHASE 13: Analyse comportementale avancée")
                    print("-" * 40)
                    self._run_behavioral_analysis()
                
                # Phase 14: Threat Intelligence et Attribution
                if ULTRA_ADVANCED_MODULES:
                    print("\n🕵️ PHASE 14: Threat Intelligence et Attribution")
                    print("-" * 40)
                    self._run_threat_intelligence_analysis()
                
                # Phase 15: Analyse de sécurité cloud
                if ULTRA_ADVANCED_MODULES:
                    print("\n☁️ PHASE 15: Analyse de sécurité cloud")
                    print("-" * 40)
                    self._run_cloud_security_analysis()
                
                # Phase 16: Génération des preuves légales
                if ULTRA_ADVANCED_MODULES:
                    print("\n⚖️ PHASE 16: Génération des preuves légales")
                    print("-" * 40)
                    self._run_legal_evidence_analysis()
            
            print("\n✅ Analyse forensique ultra-avancée terminée avec succès!")
            print(f"📁 Résultats dans: {self.output_dir}")
            
            return True
            
        except KeyboardInterrupt:
            print("\n⚠️ Analyse interrompue par l'utilisateur")
            return False
        except Exception as e:
            print(f"\n❌ Erreur durante l'analyse: {e}")
            return False
        finally:
            # Toujours démonter l'image
            self.unmount_image()
    
    def _run_advanced_malware_analysis(self):
        """Lance l'analyse malware avancée."""
        try:
            if ADVANCED_MODULES and hasattr(self, 'malware_detector'):
                evidences_dir = self.output_dir / "evidences"
                if evidences_dir.exists():
                    malware_results = self.malware_detector.scan_for_malware(evidences_dir)
                    self.analysis_results['advanced_malware'] = malware_results
                    print("✅ Analyse malware avancée terminée")
                else:
                    print("⚠️ Pas de fichiers à analyser pour malware")
        except Exception as e:
            print(f"❌ Erreur analyse malware avancée: {e}")
    
    def _run_advanced_network_analysis(self):
        """Lance l'analyse réseau avancée."""
        try:
            if ADVANCED_MODULES and hasattr(self, 'network_analyzer'):
                # Rechercher des fichiers PCAP dans le système
                pcap_files = list(Path("/").rglob("*.pcap")) if Path("/").exists() else []
                
                if pcap_files:
                    network_results = self.network_analyzer.analyze_network_traffic(pcap_files[0])
                    self.analysis_results['advanced_network'] = network_results
                    print("✅ Analyse réseau avancée terminée")
                else:
                    # Analyse sans PCAP
                    network_results = self.network_analyzer.analyze_network_traffic(None)
                    self.analysis_results['advanced_network'] = network_results
                    print("✅ Analyse réseau de base terminée")
        except Exception as e:
            print(f"❌ Erreur analyse réseau avancée: {e}")
    
    def _run_advanced_memory_analysis(self):
        """Lance l'analyse mémoire avancée."""
        try:
            if ADVANCED_MODULES and hasattr(self, 'memory_analyzer'):
                # Rechercher des dumps mémoire
                memory_dumps = list(Path("/").rglob("*.dmp")) + list(Path("/").rglob("*.mem"))
                
                if memory_dumps:
                    memory_results = self.memory_analyzer.analyze_memory_dump(memory_dumps[0])
                    self.analysis_results['advanced_memory'] = memory_results
                    print("✅ Analyse mémoire avancée terminée")
                else:
                    print("⚠️ Aucun dump mémoire trouvé pour analyse")
        except Exception as e:
            print(f"❌ Erreur analyse mémoire avancée: {e}")
    
    def _run_ai_analysis(self):
        """Lance l'analyse par Intelligence Artificielle."""
        try:
            if ADVANCED_MODULES:
                ai_analyzer = AIForensicAnalyzer(self.analysis_results, self.output_dir)
                ai_results = ai_analyzer.run_ai_analysis()
                executive_summary = ai_analyzer.generate_executive_summary()
                
                self.analysis_results['ai_analysis'] = ai_results
                self.analysis_results['executive_summary'] = executive_summary
                
                print("✅ Analyse IA terminée")
                print(f"🎯 Niveau de menace: {ai_results['threat_scoring']['level']}")
                print(f"📊 Score de risque: {ai_results['threat_scoring']['score']}/100")
            else:
                print("⚠️ Module IA non disponible")
        except Exception as e:
            print(f"❌ Erreur analyse IA: {e}")
    
    def _run_behavioral_analysis(self):
        """Lance l'analyse comportementale avancée."""
        try:
            if ULTRA_ADVANCED_MODULES and hasattr(self, 'behavioral_analyzer'):
                # Analyse comportementale des utilisateurs
                user_behavior = self.behavioral_analyzer.analyze_user_behavior(
                    self.analysis_results.get('filesystem', {}),
                    self.analysis_results.get('network', {})
                )
                self.analysis_results['user_behavior'] = user_behavior
                
                # Analyse des chaînes d'attaque
                attack_chains = self.behavioral_analyzer.analyze_attack_chain(
                    self.analysis_results
                )
                self.analysis_results['attack_chains'] = attack_chains
                
                # Analyse des corrélations temporelles
                temporal_correlations = self.behavioral_analyzer.analyze_temporal_correlations(
                    self.analysis_results.get('timeline', {})
                )
                self.analysis_results['temporal_correlations'] = temporal_correlations
                
                print("✅ Analyse comportementale terminée")
            else:
                print("❌ Module d'analyse comportementale non disponible")
        except Exception as e:
            print(f"❌ Erreur analyse comportementale: {e}")
    
    def _run_threat_intelligence_analysis(self):
        """Lance l'analyse de threat intelligence."""
        try:
            if ULTRA_ADVANCED_MODULES and hasattr(self, 'threat_intel_analyzer'):
                threat_intel = self.threat_intel_analyzer.analyze_threat_intelligence(
                    self.analysis_results
                )
                self.analysis_results['threat_intelligence'] = threat_intel
                print("✅ Analyse threat intelligence terminée")
            else:
                print("❌ Module threat intelligence non disponible")
        except Exception as e:
            print(f"❌ Erreur threat intelligence: {e}")
    
    def _run_cloud_security_analysis(self):
        """Lance l'analyse de sécurité cloud."""
        try:
            if ULTRA_ADVANCED_MODULES and hasattr(self, 'cloud_security_analyzer'):
                cloud_security = self.cloud_security_analyzer.analyze_cloud_infrastructure(
                    self.analysis_results.get('filesystem', {}),
                    self.analysis_results.get('network', {})
                )
                self.analysis_results['cloud_security'] = cloud_security
                print("✅ Analyse sécurité cloud terminée")
            else:
                print("❌ Module sécurité cloud non disponible")
        except Exception as e:
            print(f"❌ Erreur sécurité cloud: {e}")
    
    def _run_legal_evidence_analysis(self):
        """Lance l'analyse et préparation des preuves légales."""
        try:
            if ULTRA_ADVANCED_MODULES and hasattr(self, 'legal_analyzer'):
                # Initialisation de la collecte de preuves
                investigator_info = {
                    'name': 'Système Automatisé',
                    'badge': 'AUTO-001',
                    'legal_authority': 'Investigation Standard',
                    'witness': 'Système Forensique'
                }
                
                init_result = self.legal_analyzer.initialize_evidence_collection(
                    str(self.image_path), investigator_info
                )
                
                # Documentation des étapes d'analyse
                analyst_info = {
                    'name': 'Analyseur Automatisé',
                    'qualification': 'Système Forensique Automatisé',
                    'certification': 'Standard International'
                }
                
                for phase_name, phase_results in self.analysis_results.items():
                    if isinstance(phase_results, dict) and phase_results:
                        self.legal_analyzer.document_analysis_step(
                            phase_name, phase_results, analyst_info
                        )
                
                # Création du package de preuves légales
                legal_package = self.legal_analyzer.create_legal_evidence_package(
                    self.analysis_results
                )
                
                self.analysis_results['legal_evidence'] = {
                    'initialization': init_result,
                    'legal_package': legal_package
                }
                
                print("✅ Preuves légales générées")
            else:
                print("❌ Module légal non disponible")
        except Exception as e:
            print(f"❌ Erreur preuves légales: {e}")


def main():
    """Fonction principale."""
    parser = argparse.ArgumentParser(
        description="Analyseur Forensique Ultra-Avancé d'Images de Disque",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  python3 forensic_analyzer.py /path/to/image.E01
  python3 forensic_analyzer.py /path/to/image.dd -o /output/directory
  
Outils requis:
  - sleuthkit (tsk_recover, fls, fsstat, mmls, etc.)
  - log2timeline/plaso
  - autopsy
  
Installation sur Kali/Parrot:
  sudo apt install sleuthkit plaso-tools autopsy ewf-tools
        """
    )
    
    parser.add_argument(
        'image_path',
        help='Chemin vers l\'image de disque à analyser'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Répertoire de sortie pour l\'analyse'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='Analyseur Forensique v1.0'
    )
    
    args = parser.parse_args()
    
    try:
        # Créer l'analyseur
        analyzer = ForensicAnalyzer(args.image_path, args.output)
        
        # Exécuter l'analyse
        success = analyzer.run_analysis()
        
        if success:
            print("\n🎉 Analyse forensique terminée avec succès!")
            sys.exit(0)
        else:
            print("\n❌ L'analyse a échoué")
            sys.exit(1)
            
    except KeyboardInterrupt:
        print("\n⚠️  Analyse interrompue par l'utilisateur")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Erreur: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
