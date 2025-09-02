#!/usr/bin/env python3
"""
Module d'analyse mémoire avancée avec Volatility3
==================================================
"""

import os
import subprocess
import json
from pathlib import Path

class AdvancedMemoryAnalyzer:
    """Analyseur mémoire avancé utilisant Volatility3."""
    
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir)
        self.memory_dir = self.output_dir / "memory_analysis"
        self.memory_dir.mkdir(parents=True, exist_ok=True)
    
    def analyze_memory_dump(self, dump_path):
        """Analyse complète d'un dump mémoire."""
        print("🧠 Analyse mémoire avancée avec Volatility3...")
        
        analyses = {
            'processes': self._analyze_processes(dump_path),
            'network_connections': self._analyze_network_connections(dump_path),
            'dlls': self._analyze_dlls(dump_path),
            'handles': self._analyze_handles(dump_path),
            'registry': self._analyze_registry_memory(dump_path),
            'malware_detection': self._detect_malware_memory(dump_path),
            'rootkit_detection': self._detect_rootkits(dump_path)
        }
        
        return analyses
    
    def _analyze_processes(self, dump_path):
        """Analyse des processus en mémoire."""
        try:
            cmd = ['vol.py', '-f', str(dump_path), 'windows.pslist']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                output_file = self.memory_dir / "processes.txt"
                with open(output_file, 'w') as f:
                    f.write(result.stdout)
                return result.stdout
        except Exception as e:
            print(f"⚠️ Erreur analyse processus: {e}")
        return None
    
    def _analyze_network_connections(self, dump_path):
        """Analyse des connexions réseau actives."""
        try:
            cmd = ['vol.py', '-f', str(dump_path), 'windows.netscan']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                output_file = self.memory_dir / "network_connections.txt"
                with open(output_file, 'w') as f:
                    f.write(result.stdout)
                return result.stdout
        except Exception as e:
            print(f"⚠️ Erreur analyse réseau: {e}")
        return None
    
    def _detect_malware_memory(self, dump_path):
        """Détection de malware en mémoire."""
        malware_indicators = []
        
        try:
            # Recherche de processus suspects
            cmd = ['vol.py', '-f', str(dump_path), 'windows.malfind']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                output_file = self.memory_dir / "malware_detection.txt"
                with open(output_file, 'w') as f:
                    f.write(result.stdout)
                malware_indicators.append("malfind_detected")
                
        except Exception as e:
            print(f"⚠️ Erreur détection malware: {e}")
            
        return malware_indicators
    
    def _detect_rootkits(self, dump_path):
        """Détection de rootkits."""
        try:
            cmd = ['vol.py', '-f', str(dump_path), 'windows.driverirp']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                output_file = self.memory_dir / "rootkit_detection.txt"
                with open(output_file, 'w') as f:
                    f.write(result.stdout)
                return result.stdout
        except Exception as e:
            print(f"⚠️ Erreur détection rootkit: {e}")
        return None
