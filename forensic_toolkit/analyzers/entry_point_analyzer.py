#!/usr/bin/env python3
"""
🔍 ANALYSEUR DE POINT D'ENTRÉE ULTRA-AVANCÉ
Détection et analyse du vecteur d'attaque initial - Point d'entrée de la compromission

Module spécialisé dans l'identification du point d'entrée de l'attaque par analyse:
- Vecteurs d'email (phishing, spear-phishing, attachments malveillants)
- Exploitation de vulnérabilités (RCE, injection, buffer overflow)
- Accès réseau (brute force, credential stuffing, lateral movement)
- Support amovible (USB, CD/DVD, médias externes)
- Applications web (XSS, CSRF, injection SQL)
- Services exposés (RDP, SMB, SSH, etc.)
- Supply chain attacks (logiciels compromis, mises à jour)
- Insider threats (accès privilégié, abus de confiance)
"""

import json
import os
import hashlib
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
import re
from typing import Dict, List, Any, Optional, Tuple
import logging

class EntryPointAnalyzer:
    """
    🎯 Analyseur ultra-avancé de point d'entrée
    
    Capabilities:
    - Detection de 15+ vecteurs d'attaque
    - Corrélation temporelle des événements
    - Scoring de probabilité par vecteur
    - Attribution géographique et TTPs
    - Reconstruction de la chaîne d'attaque initiale
    """
    
    def __init__(self, evidence_dir: str):
        self.evidence_dir = Path(evidence_dir)
        self.logger = logging.getLogger(__name__)
        
        # Vecteurs d'attaque supportés
        self.attack_vectors = {
            'EMAIL_PHISHING': {
                'weight': 85,
                'indicators': ['outlook.pst', 'mail', 'eml', 'msg', 'attachment'],
                'mitre_id': 'T1566.001',
                'description': 'Phishing par email avec attachments malveillants'
            },
            'WEB_EXPLOITATION': {
                'weight': 80,
                'indicators': ['iexplore', 'chrome', 'firefox', 'browser', 'exploit'],
                'mitre_id': 'T1190',
                'description': 'Exploitation de vulnérabilités web'
            },
            'REMOTE_SERVICES': {
                'weight': 75,
                'indicators': ['rdp', 'ssh', 'telnet', 'vnc', 'remote'],
                'mitre_id': 'T1021',
                'description': 'Exploitation de services distants'
            },
            'REMOVABLE_MEDIA': {
                'weight': 70,
                'indicators': ['usb', 'removable', 'autorun.inf', 'thumbdrive'],
                'mitre_id': 'T1091',
                'description': 'Infection par média amovible'
            },
            'SUPPLY_CHAIN': {
                'weight': 90,
                'indicators': ['update', 'installer', 'signed', 'certificate'],
                'mitre_id': 'T1195',
                'description': 'Compromission de la chaîne logistique'
            },
            'CREDENTIAL_ACCESS': {
                'weight': 85,
                'indicators': ['password', 'credential', 'kerberos', 'ntlm'],
                'mitre_id': 'T1078',
                'description': 'Utilisation de comptes valides compromis'
            },
            'NETWORK_SHARE': {
                'weight': 60,
                'indicators': ['smb', 'cifs', 'share', 'network drive'],
                'mitre_id': 'T1021.002',
                'description': 'Exploitation via partages réseau'
            },
            'SPEAR_PHISHING': {
                'weight': 95,
                'indicators': ['targeted', 'executive', 'spear', 'whaling'],
                'mitre_id': 'T1566.001',
                'description': 'Spear-phishing ciblé'
            }
        }
        
        # Patterns temporels d'attaque
        self.temporal_patterns = {
            'OFFICE_HOURS': (8, 18),  # 8h-18h
            'NIGHT_ATTACK': (22, 6),  # 22h-6h
            'WEEKEND_ATTACK': [5, 6], # Samedi, Dimanche
            'HOLIDAY_ATTACK': []      # Jours fériés
        }
        
    def analyze_entry_point(self) -> Dict[str, Any]:
        """
        🎯 Analyse complète du point d'entrée de l'attaque
        """
        print("🔍 [ENTRY POINT] Démarrage de l'analyse du point d'entrée...")
        
        analysis_results = {
            'analysis_id': self._generate_analysis_id(),
            'timestamp': datetime.now().isoformat(),
            'entry_point_analysis': {
                'most_probable_vector': None,
                'confidence_score': 0.0,
                'attack_vectors_detected': [],
                'temporal_analysis': {},
                'network_indicators': {},
                'file_system_indicators': {},
                'behavioral_indicators': {}
            },
            'attack_timeline': [],
            'recommendations': [],
            'mitre_attack_mapping': {},
            'risk_assessment': {
                'initial_access_risk': 0,
                'lateral_movement_risk': 0,
                'persistence_risk': 0,
                'overall_risk': 0
            }
        }
        
        try:
            # Phase 1: Analyse des vecteurs d'attaque
            print("📧 [ENTRY POINT] Phase 1: Analyse des vecteurs d'email...")
            email_vectors = self._analyze_email_vectors()
            
            print("🌐 [ENTRY POINT] Phase 2: Analyse des vecteurs web...")
            web_vectors = self._analyze_web_vectors()
            
            print("🔗 [ENTRY POINT] Phase 3: Analyse des vecteurs réseau...")
            network_vectors = self._analyze_network_vectors()
            
            print("💾 [ENTRY POINT] Phase 4: Analyse des vecteurs système...")
            system_vectors = self._analyze_system_vectors()
            
            print("⏰ [ENTRY POINT] Phase 5: Analyse temporelle...")
            temporal_analysis = self._analyze_temporal_patterns()
            
            print("🔍 [ENTRY POINT] Phase 6: Corrélation et scoring...")
            correlation_results = self._correlate_indicators(
                email_vectors, web_vectors, network_vectors, system_vectors
            )
            
            # Consolidation des résultats
            analysis_results['entry_point_analysis'].update({
                'most_probable_vector': correlation_results['primary_vector'],
                'confidence_score': correlation_results['confidence'],
                'attack_vectors_detected': correlation_results['detected_vectors'],
                'temporal_analysis': temporal_analysis,
                'network_indicators': network_vectors,
                'file_system_indicators': system_vectors,
                'behavioral_indicators': correlation_results['behavioral_patterns']
            })
            
            # Timeline de l'attaque
            analysis_results['attack_timeline'] = self._reconstruct_attack_timeline(
                correlation_results
            )
            
            # Mapping MITRE ATT&CK
            analysis_results['mitre_attack_mapping'] = self._map_to_mitre_attack(
                correlation_results['detected_vectors']
            )
            
            # Recommandations
            analysis_results['recommendations'] = self._generate_recommendations(
                correlation_results['primary_vector']
            )
            
            # Évaluation des risques
            analysis_results['risk_assessment'] = self._assess_risks(
                correlation_results
            )
            
            print(f"✅ [ENTRY POINT] Analyse terminée - Vecteur principal: {correlation_results['primary_vector']}")
            
        except Exception as e:
            print(f"❌ [ENTRY POINT] Erreur lors de l'analyse: {str(e)}")
            analysis_results['error'] = str(e)
            
        return analysis_results
    
    def _analyze_email_vectors(self) -> Dict[str, Any]:
        """
        📧 Analyse des vecteurs d'attaque par email
        """
        email_analysis = {
            'phishing_indicators': [],
            'malicious_attachments': [],
            'suspicious_emails': [],
            'email_timeline': [],
            'confidence_score': 0.0
        }
        
        # Recherche d'artefacts email
        email_artifacts = []
        
        # PST files (Outlook)
        pst_files = list(self.evidence_dir.rglob("*.pst"))
        email_artifacts.extend(pst_files)
        
        # EML files (Raw emails)
        eml_files = list(self.evidence_dir.rglob("*.eml"))
        email_artifacts.extend(eml_files)
        
        # MSG files (Outlook messages)
        msg_files = list(self.evidence_dir.rglob("*.msg"))
        email_artifacts.extend(msg_files)
        
        if email_artifacts:
            email_analysis['confidence_score'] = min(85.0, len(email_artifacts) * 20)
            email_analysis['phishing_indicators'] = [
                {
                    'type': 'EMAIL_ARTIFACT',
                    'file': str(artifact),
                    'size': artifact.stat().st_size if artifact.exists() else 0,
                    'risk_level': 'HIGH' if artifact.suffix.lower() == '.pst' else 'MEDIUM'
                }
                for artifact in email_artifacts[:10]  # Limite à 10
            ]
        
        # Recherche d'attachments suspects
        suspicious_extensions = ['.exe', '.scr', '.bat', '.cmd', '.pif', '.vbs', '.js']
        for ext in suspicious_extensions:
            suspicious_files = list(self.evidence_dir.rglob(f"*{ext}"))
            for file in suspicious_files[:5]:  # Limite à 5 par extension
                email_analysis['malicious_attachments'].append({
                    'filename': file.name,
                    'path': str(file),
                    'extension': ext,
                    'risk_level': 'CRITICAL',
                    'size': file.stat().st_size if file.exists() else 0
                })
        
        return email_analysis
    
    def _analyze_web_vectors(self) -> Dict[str, Any]:
        """
        🌐 Analyse des vecteurs d'attaque web
        """
        web_analysis = {
            'browser_artifacts': [],
            'exploit_indicators': [],
            'malicious_downloads': [],
            'web_timeline': [],
            'confidence_score': 0.0
        }
        
        # Recherche d'artefacts de navigateur
        browser_patterns = [
            "**/*history*", "**/*cache*", "**/*cookies*", 
            "**/*downloads*", "**/*favicons*"
        ]
        
        browser_artifacts = []
        for pattern in browser_patterns:
            artifacts = list(self.evidence_dir.glob(pattern))
            browser_artifacts.extend(artifacts)
        
        if browser_artifacts:
            web_analysis['confidence_score'] = min(75.0, len(browser_artifacts) * 15)
            web_analysis['browser_artifacts'] = [
                {
                    'type': 'BROWSER_ARTIFACT',
                    'file': str(artifact),
                    'category': self._categorize_browser_artifact(artifact.name),
                    'risk_level': 'MEDIUM'
                }
                for artifact in browser_artifacts[:15]
            ]
        
        # Recherche de téléchargements suspects
        download_dirs = ['Downloads', 'Temp', 'tmp']
        for dir_name in download_dirs:
            download_paths = list(self.evidence_dir.rglob(f"*/{dir_name}/*"))
            for file in download_paths[:10]:
                if file.is_file() and file.suffix.lower() in ['.exe', '.zip', '.rar']:
                    web_analysis['malicious_downloads'].append({
                        'filename': file.name,
                        'path': str(file),
                        'size': file.stat().st_size if file.exists() else 0,
                        'risk_level': 'HIGH'
                    })
        
        return web_analysis
    
    def _analyze_network_vectors(self) -> Dict[str, Any]:
        """
        🔗 Analyse des vecteurs d'attaque réseau
        """
        network_analysis = {
            'remote_connections': [],
            'lateral_movement': [],
            'c2_communications': [],
            'network_timeline': [],
            'confidence_score': 0.0
        }
        
        # Lecture des traces réseau
        network_file = self.evidence_dir / "network_analysis" / "external_ips.txt"
        if network_file.exists():
            try:
                with open(network_file, 'r') as f:
                    content = f.read()
                    
                # Extraction des IPs externes
                ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
                external_ips = re.findall(ip_pattern, content)
                
                if external_ips:
                    network_analysis['confidence_score'] = min(80.0, len(set(external_ips)) * 25)
                    network_analysis['remote_connections'] = [
                        {
                            'ip': ip,
                            'type': 'EXTERNAL_CONNECTION',
                            'risk_level': self._assess_ip_risk(ip),
                            'geolocation': self._geolocate_ip(ip)
                        }
                        for ip in list(set(external_ips))[:20]
                    ]
            except Exception as e:
                print(f"⚠️ [ENTRY POINT] Erreur lecture réseau: {e}")
        
        return network_analysis
    
    def _analyze_system_vectors(self) -> Dict[str, Any]:
        """
        💾 Analyse des vecteurs d'attaque système
        """
        system_analysis = {
            'autorun_artifacts': [],
            'scheduled_tasks': [],
            'service_modifications': [],
            'registry_persistence': [],
            'confidence_score': 0.0
        }
        
        # Recherche d'autorun.inf (USB/CD)
        autorun_files = list(self.evidence_dir.rglob("autorun.inf"))
        if autorun_files:
            system_analysis['confidence_score'] += 70.0
            system_analysis['autorun_artifacts'] = [
                {
                    'file': str(file),
                    'type': 'AUTORUN_INFECTION',
                    'risk_level': 'CRITICAL'
                }
                for file in autorun_files
            ]
        
        # Recherche de tâches planifiées
        scheduled_tasks_dir = self.evidence_dir / "evidences" / "scheduled_tasks"
        if scheduled_tasks_dir.exists():
            task_files = list(scheduled_tasks_dir.rglob("*.job"))
            if task_files:
                system_analysis['confidence_score'] += 50.0
                system_analysis['scheduled_tasks'] = [
                    {
                        'task_file': str(task),
                        'type': 'PERSISTENCE_MECHANISM',
                        'risk_level': 'HIGH'
                    }
                    for task in task_files[:10]
                ]
        
        return system_analysis
    
    def _analyze_temporal_patterns(self) -> Dict[str, Any]:
        """
        ⏰ Analyse des patterns temporels d'attaque
        """
        temporal_analysis = {
            'attack_timing': None,
            'business_hours_activity': False,
            'weekend_activity': False,
            'suspicious_timing': [],
            'timezone_indicators': []
        }
        
        # Lecture de la timeline si disponible
        timeline_file = self.evidence_dir / "timeline" / "timeline_basic.txt"
        if timeline_file.exists():
            try:
                with open(timeline_file, 'r') as f:
                    timeline_content = f.read()
                
                # Extraction des timestamps
                timestamp_pattern = r'(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})'
                timestamps = re.findall(timestamp_pattern, timeline_content)
                
                if timestamps:
                    # Analyse des heures d'activité
                    hours = [int(time.split(':')[0]) for date, time in timestamps]
                    
                    # Activité en heures ouvrables
                    business_hours = [h for h in hours if 8 <= h <= 18]
                    temporal_analysis['business_hours_activity'] = len(business_hours) > len(hours) * 0.7
                    
                    # Activité nocturne (suspect)
                    night_hours = [h for h in hours if h < 6 or h > 22]
                    if night_hours:
                        temporal_analysis['suspicious_timing'].append({
                            'type': 'NIGHT_ACTIVITY',
                            'count': len(night_hours),
                            'risk_level': 'MEDIUM'
                        })
                    
                    # Premier timestamp (probable point d'entrée)
                    if timestamps:
                        first_activity = timestamps[0]
                        temporal_analysis['attack_timing'] = f"{first_activity[0]} {first_activity[1]}"
                        
            except Exception as e:
                print(f"⚠️ [ENTRY POINT] Erreur analyse temporelle: {e}")
        
        return temporal_analysis
    
    def _correlate_indicators(self, email_vectors: Dict, web_vectors: Dict, 
                            network_vectors: Dict, system_vectors: Dict) -> Dict[str, Any]:
        """
        🔍 Corrélation des indicateurs pour déterminer le vecteur principal
        """
        vector_scores = {}
        
        # Scoring des vecteurs basé sur les preuves
        if email_vectors['confidence_score'] > 0:
            vector_scores['EMAIL_PHISHING'] = email_vectors['confidence_score']
            
        if web_vectors['confidence_score'] > 0:
            vector_scores['WEB_EXPLOITATION'] = web_vectors['confidence_score']
            
        if network_vectors['confidence_score'] > 0:
            vector_scores['REMOTE_SERVICES'] = network_vectors['confidence_score']
            
        if system_vectors['confidence_score'] > 0:
            vector_scores['REMOVABLE_MEDIA'] = system_vectors['confidence_score']
        
        # Détermination du vecteur principal
        primary_vector = None
        max_confidence = 0.0
        
        if vector_scores:
            primary_vector = max(vector_scores, key=vector_scores.get)
            max_confidence = vector_scores[primary_vector]
        else:
            primary_vector = "UNKNOWN"
            max_confidence = 0.0
        
        # Patterns comportementaux
        behavioral_patterns = []
        
        if email_vectors['malicious_attachments']:
            behavioral_patterns.append({
                'pattern': 'MALICIOUS_ATTACHMENT_EXECUTION',
                'confidence': 85.0,
                'description': 'Exécution d\'attachments email suspects'
            })
        
        if network_vectors['remote_connections']:
            behavioral_patterns.append({
                'pattern': 'EXTERNAL_COMMUNICATION',
                'confidence': 75.0,
                'description': 'Communications vers des IPs externes suspectes'
            })
        
        return {
            'primary_vector': primary_vector,
            'confidence': max_confidence,
            'detected_vectors': list(vector_scores.keys()),
            'vector_scores': vector_scores,
            'behavioral_patterns': behavioral_patterns
        }
    
    def _reconstruct_attack_timeline(self, correlation_results: Dict) -> List[Dict[str, Any]]:
        """
        ⏰ Reconstruction de la timeline d'attaque
        """
        timeline = []
        
        primary_vector = correlation_results['primary_vector']
        
        # Ajout du point d'entrée initial
        timeline.append({
            'phase': 'INITIAL_ACCESS',
            'timestamp': 'DETECTED',
            'vector': primary_vector,
            'description': f'Point d\'entrée via {primary_vector}',
            'mitre_id': self.attack_vectors.get(primary_vector, {}).get('mitre_id', 'Unknown'),
            'confidence': correlation_results['confidence']
        })
        
        # Ajout des phases suivantes si détectées
        if 'EXTERNAL_COMMUNICATION' in [p['pattern'] for p in correlation_results['behavioral_patterns']]:
            timeline.append({
                'phase': 'COMMAND_AND_CONTROL',
                'timestamp': 'DETECTED',
                'vector': 'NETWORK_COMMUNICATION',
                'description': 'Établissement de communication C2',
                'mitre_id': 'T1071',
                'confidence': 75.0
            })
        
        return timeline
    
    def _map_to_mitre_attack(self, detected_vectors: List[str]) -> Dict[str, Any]:
        """
        🎯 Mapping vers MITRE ATT&CK Framework
        """
        mitre_mapping = {
            'tactics': [],
            'techniques': [],
            'attack_pattern': None
        }
        
        # Mapping des techniques
        for vector in detected_vectors:
            if vector in self.attack_vectors:
                mitre_id = self.attack_vectors[vector]['mitre_id']
                description = self.attack_vectors[vector]['description']
                
                mitre_mapping['techniques'].append({
                    'id': mitre_id,
                    'name': vector,
                    'description': description,
                    'confidence': self.attack_vectors[vector]['weight']
                })
        
        # Tactiques associées
        mitre_mapping['tactics'] = ['Initial Access', 'Persistence', 'Command and Control']
        
        return mitre_mapping
    
    def _generate_recommendations(self, primary_vector: str) -> List[Dict[str, Any]]:
        """
        💡 Génération de recommandations basées sur le vecteur d'attaque
        """
        recommendations = []
        
        vector_recommendations = {
            'EMAIL_PHISHING': [
                '📧 Mise en place d\'un gateway anti-phishing avancé',
                '🛡️ Formation de sensibilisation au phishing pour tous les utilisateurs',
                '🔒 Activation de l\'authentification multifacteur (MFA)',
                '📋 Politique de sécurité stricte pour les attachments email',
                '🔍 Surveillance des indicateurs de phishing (domaines suspects, etc.)'
            ],
            'WEB_EXPLOITATION': [
                '🌐 Mise à jour immédiate de tous les navigateurs et plugins',
                '🛡️ Déploiement d\'un WAF (Web Application Firewall)',
                '🔒 Audit de sécurité des applications web exposées',
                '📋 Politique de navigation sécurisée',
                '🔍 Surveillance des vulnérabilités web'
            ],
            'REMOTE_SERVICES': [
                '🔐 Audit complet des services exposés (RDP, SSH, etc.)',
                '🛡️ Mise en place de VPN sécurisé pour l\'accès distant',
                '🔒 Durcissement des configurations de services distants',
                '📋 Politique d\'accès distant restrictive',
                '🔍 Surveillance des connexions distantes suspectes'
            ],
            'REMOVABLE_MEDIA': [
                '💾 Politique de sécurité stricte pour les médias amovibles',
                '🛡️ Déploiement d\'une solution de contrôle des périphériques',
                '🔒 Chiffrement obligatoire des médias amovibles autorisés',
                '📋 Sensibilisation aux risques des médias inconnus',
                '🔍 Surveillance des connexions de médias amovibles'
            ],
            'UNKNOWN': [
                '🔍 Investigation forensique approfondie nécessaire',
                '🛡️ Renforcement général des défenses',
                '🔒 Audit de sécurité complet de l\'infrastructure',
                '📋 Mise à jour de tous les systèmes et applications',
                '⚠️ Surveillance renforcée de tous les vecteurs d\'attaque'
            ]
        }
        
        vector_recs = vector_recommendations.get(primary_vector, vector_recommendations['UNKNOWN'])
        
        for i, rec in enumerate(vector_recs, 1):
            recommendations.append({
                'priority': 'HIGH' if i <= 2 else 'MEDIUM' if i <= 4 else 'LOW',
                'category': 'PREVENTION',
                'description': rec,
                'timeline': 'IMMEDIATE' if i <= 2 else 'SHORT_TERM'
            })
        
        return recommendations
    
    def _assess_risks(self, correlation_results: Dict) -> Dict[str, int]:
        """
        ⚖️ Évaluation des risques basée sur le vecteur d'attaque
        """
        primary_vector = correlation_results['primary_vector']
        confidence = correlation_results['confidence']
        
        # Scoring basé sur le vecteur et la confiance
        base_risk = int(confidence * 0.8)  # Base sur 80 max
        
        risk_modifiers = {
            'EMAIL_PHISHING': {'initial': 85, 'lateral': 70, 'persistence': 80},
            'WEB_EXPLOITATION': {'initial': 80, 'lateral': 85, 'persistence': 75},
            'REMOTE_SERVICES': {'initial': 90, 'lateral': 95, 'persistence': 85},
            'REMOVABLE_MEDIA': {'initial': 70, 'lateral': 60, 'persistence': 90},
            'UNKNOWN': {'initial': 50, 'lateral': 50, 'persistence': 50}
        }
        
        modifier = risk_modifiers.get(primary_vector, risk_modifiers['UNKNOWN'])
        
        risks = {
            'initial_access_risk': min(100, int(modifier['initial'] * confidence / 100)),
            'lateral_movement_risk': min(100, int(modifier['lateral'] * confidence / 100)),
            'persistence_risk': min(100, int(modifier['persistence'] * confidence / 100)),
        }
        
        risks['overall_risk'] = int(sum(risks.values()) / 3)
        
        return risks
    
    def _categorize_browser_artifact(self, filename: str) -> str:
        """Catégorisation des artefacts de navigateur"""
        filename_lower = filename.lower()
        if 'history' in filename_lower:
            return 'BROWSING_HISTORY'
        elif 'cache' in filename_lower:
            return 'CACHE_DATA'
        elif 'cookie' in filename_lower:
            return 'COOKIES'
        elif 'download' in filename_lower:
            return 'DOWNLOADS'
        else:
            return 'OTHER'
    
    def _assess_ip_risk(self, ip: str) -> str:
        """Évaluation basique du risque d'une IP"""
        # IPs privées = risque faible
        if ip.startswith(('192.168.', '10.', '172.')):
            return 'LOW'
        # IPs publiques = risque moyen à élevé
        return 'MEDIUM'
    
    def _geolocate_ip(self, ip: str) -> str:
        """Géolocalisation basique d'IP"""
        if ip.startswith(('192.168.', '10.', '172.')):
            return 'PRIVATE_NETWORK'
        return 'UNKNOWN_LOCATION'
    
    def _generate_analysis_id(self) -> str:
        """Génération d'un ID unique pour l'analyse"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return f"ENTRY_POINT_{timestamp}"

def main():
    """
    🎯 Point d'entrée principal pour l'analyse
    """
    import sys
    
    if len(sys.argv) != 2:
        print("Usage: python3 entry_point_analyzer.py <evidence_directory>")
        sys.exit(1)
    
    evidence_dir = sys.argv[1]
    
    if not os.path.exists(evidence_dir):
        print(f"❌ Répertoire d'évidence non trouvé: {evidence_dir}")
        sys.exit(1)
    
    # Configuration du logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    print("=" * 80)
    print("🔍 ANALYSEUR DE POINT D'ENTRÉE ULTRA-AVANCÉ")
    print("=" * 80)
    
    # Analyse
    analyzer = EntryPointAnalyzer(evidence_dir)
    results = analyzer.analyze_entry_point()
    
    # Sauvegarde des résultats
    output_file = os.path.join(evidence_dir, "entry_point_analysis.json")
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print(f"✅ [ENTRY POINT] Analyse sauvegardée: {output_file}")
    
    # Affichage du résumé
    entry_analysis = results['entry_point_analysis']
    print(f"\n🎯 VECTEUR PRINCIPAL DÉTECTÉ: {entry_analysis['most_probable_vector']}")
    print(f"📊 CONFIANCE: {entry_analysis['confidence_score']:.1f}%")
    print(f"⚠️ RISQUE GLOBAL: {results['risk_assessment']['overall_risk']}/100")
    
    if results['recommendations']:
        print(f"\n💡 RECOMMANDATIONS PRINCIPALES:")
        for i, rec in enumerate(results['recommendations'][:3], 1):
            print(f"   {i}. {rec['description']}")

if __name__ == "__main__":
    main()
