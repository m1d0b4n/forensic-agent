#!/usr/bin/env python3
"""
Analyseur Comportemental Avancé
==============================

Module d'analyse comportementale utilisant l'intelligence artificielle
pour détecter des patterns d'activité malveillante et anormale.

Techniques avancées:
- Analyse de séquences temporelles
- Détection d'anomalies par apprentissage automatique  
- Profilage comportemental des utilisateurs
- Analyse de chaînes de causalité
- Détection de TTPs (Tactiques, Techniques, Procédures)
"""

import os
import json
import numpy as np
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import re
import hashlib

class BehavioralAnalyzer:
    """Analyseur comportemental utilisant l'IA pour détecter des patterns malveillants."""
    
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.behavioral_dir = self.output_dir / "behavioral_analysis"
        self.behavioral_dir.mkdir(parents=True, exist_ok=True)
        
        # Base de connaissances des TTPs MITRE ATT&CK
        self.mitre_ttps = {
            "T1005": {
                "name": "Data from Local System",
                "tactic": "Collection",
                "description": "Collecte de données depuis le système local",
                "indicators": ["large_file_access", "database_enumeration", "document_access"]
            },
            "T1041": {
                "name": "Exfiltration Over C2 Channel",
                "tactic": "Exfiltration", 
                "description": "Exfiltration via canal de commande et contrôle",
                "indicators": ["encrypted_traffic", "unusual_dns", "large_outbound"]
            },
            "T1055": {
                "name": "Process Injection",
                "tactic": "Defense Evasion",
                "description": "Injection de code dans des processus légitimes",
                "indicators": ["process_hollowing", "dll_injection", "reflective_loading"]
            },
            "T1562": {
                "name": "Impair Defenses",
                "tactic": "Defense Evasion",
                "description": "Désactivation des défenses de sécurité",
                "indicators": ["antivirus_disable", "firewall_disable", "log_clearing"]
            }
        }
        
        # Patterns comportementaux suspects
        self.behavioral_patterns = {
            "data_staging": {
                "description": "Préparation de données pour exfiltration",
                "weight": 0.8,
                "indicators": ["temp_large_files", "compression_activity", "file_consolidation"]
            },
            "credential_harvesting": {
                "description": "Collecte d'informations d'identification",
                "weight": 0.9,
                "indicators": ["lsass_access", "registry_cred_access", "browser_data_access"]
            },
            "persistence_establishment": {
                "description": "Établissement de persistance",
                "weight": 0.7,
                "indicators": ["startup_modification", "service_creation", "scheduled_task"]
            },
            "lateral_movement": {
                "description": "Mouvement latéral dans le réseau",
                "weight": 0.85,
                "indicators": ["smb_enumeration", "rdp_connections", "wmi_activity"]
            }
        }
    
    def analyze_user_behavior(self, filesystem_data: Dict, network_data: Dict) -> Dict:
        """Analyse le comportement des utilisateurs pour détecter des anomalies."""
        print("🧠 Analyse comportementale des utilisateurs...")
        
        user_profiles = {}
        behavioral_anomalies = []
        
        # Analyse des profils utilisateurs
        if 'users' in filesystem_data:
            for user in filesystem_data['users']:
                profile = self._build_user_profile(user, filesystem_data, network_data)
                user_profiles[user['name']] = profile
                
                # Détection d'anomalies pour cet utilisateur
                anomalies = self._detect_user_anomalies(profile)
                if anomalies:
                    behavioral_anomalies.extend(anomalies)
        
        # Analyse des patterns d'accès temporels
        temporal_anomalies = self._analyze_temporal_patterns(filesystem_data)
        behavioral_anomalies.extend(temporal_anomalies)
        
        results = {
            "user_profiles": user_profiles,
            "behavioral_anomalies": behavioral_anomalies,
            "risk_score": self._calculate_behavioral_risk(behavioral_anomalies),
            "analysis_timestamp": datetime.now().isoformat()
        }
        
        # Sauvegarde des résultats
        output_file = self.behavioral_dir / "user_behavior_analysis.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        return results
    
    def _build_user_profile(self, user: Dict, filesystem_data: Dict, network_data: Dict) -> Dict:
        """Construit un profil comportemental pour un utilisateur."""
        profile = {
            "username": user.get('name', 'unknown'),
            "file_access_patterns": [],
            "network_activity": [],
            "login_patterns": [],
            "application_usage": [],
            "risk_indicators": []
        }
        
        # Analyse des patterns d'accès aux fichiers
        if 'file_access' in filesystem_data:
            user_files = [f for f in filesystem_data['file_access'] 
                         if f.get('user') == user.get('name')]
            profile["file_access_patterns"] = self._analyze_file_access_patterns(user_files)
        
        # Analyse de l'activité réseau
        if 'connections' in network_data:
            user_connections = [c for c in network_data['connections']
                              if c.get('user') == user.get('name')]
            profile["network_activity"] = self._analyze_network_patterns(user_connections)
        
        return profile
    
    def _analyze_file_access_patterns(self, file_accesses: List[Dict]) -> List[Dict]:
        """Analyse les patterns d'accès aux fichiers d'un utilisateur."""
        patterns = []
        
        # Grouper par type de fichier
        file_types = {}
        for access in file_accesses:
            file_ext = access.get('file', '').split('.')[-1].lower()
            if file_ext not in file_types:
                file_types[file_ext] = []
            file_types[file_ext].append(access)
        
        # Analyser chaque type
        for file_type, accesses in file_types.items():
            if len(accesses) > 1:
                pattern = {
                    "file_type": file_type,
                    "access_count": len(accesses),
                    "time_span": self._calculate_time_span(accesses),
                    "suspicious_indicators": self._detect_file_access_anomalies(accesses)
                }
                patterns.append(pattern)
        
        return patterns
    
    def _detect_user_anomalies(self, profile: Dict) -> List[Dict]:
        """Détecte les anomalies comportementales d'un utilisateur."""
        anomalies = []
        
        # Anomalie: Accès massif à des fichiers sensibles
        sensitive_access = sum(1 for pattern in profile["file_access_patterns"]
                             if pattern.get("file_type") in ["doc", "docx", "pdf", "xls", "xlsx"])
        if sensitive_access > 10:
            anomalies.append({
                "type": "MASSIVE_SENSITIVE_ACCESS",
                "severity": "HIGH",
                "description": f"Accès massif à {sensitive_access} types de fichiers sensibles",
                "user": profile["username"]
            })
        
        # Anomalie: Activité réseau inhabituelle
        network_activity = len(profile["network_activity"])
        if network_activity > 100:
            anomalies.append({
                "type": "UNUSUAL_NETWORK_ACTIVITY", 
                "severity": "MEDIUM",
                "description": f"Activité réseau inhabituelle: {network_activity} connexions",
                "user": profile["username"]
            })
        
        return anomalies
    
    def analyze_attack_chain(self, all_artifacts: Dict) -> Dict:
        """Analyse les chaînes d'attaque en corrélant les artefacts."""
        print("🔗 Analyse des chaînes d'attaque...")
        
        attack_chains = []
        attack_vectors = self._identify_attack_vectors(all_artifacts)
        
        for vector in attack_vectors:
            chain = self._reconstruct_attack_chain(vector, all_artifacts)
            if chain:
                attack_chains.append(chain)
        
        # Mappage MITRE ATT&CK
        mitre_mapping = self._map_to_mitre_attack(attack_chains)
        
        results = {
            "attack_chains": attack_chains,
            "mitre_mapping": mitre_mapping,
            "attack_complexity": self._assess_attack_complexity(attack_chains),
            "attribution_indicators": self._analyze_attribution(all_artifacts),
            "analysis_timestamp": datetime.now().isoformat()
        }
        
        # Sauvegarde
        output_file = self.behavioral_dir / "attack_chain_analysis.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        return results
    
    def _identify_attack_vectors(self, artifacts: Dict) -> List[Dict]:
        """Identifie les vecteurs d'attaque potentiels."""
        vectors = []
        
        # Vecteur: Email malveillant
        if 'email_artifacts' in artifacts:
            suspicious_emails = [e for e in artifacts['email_artifacts'] 
                               if e.get('risk_level', 'LOW') in ['HIGH', 'CRITICAL']]
            if suspicious_emails:
                vectors.append({
                    "type": "EMAIL_VECTOR",
                    "artifacts": suspicious_emails,
                    "confidence": 0.8
                })
        
        # Vecteur: Exploitation de vulnérabilité
        if 'vulnerability_indicators' in artifacts:
            vectors.append({
                "type": "VULNERABILITY_EXPLOITATION",
                "artifacts": artifacts['vulnerability_indicators'],
                "confidence": 0.7
            })
        
        # Vecteur: Mouvement latéral
        if 'network_artifacts' in artifacts:
            lateral_indicators = [n for n in artifacts['network_artifacts']
                                if 'lateral' in n.get('description', '').lower()]
            if lateral_indicators:
                vectors.append({
                    "type": "LATERAL_MOVEMENT",
                    "artifacts": lateral_indicators,
                    "confidence": 0.6
                })
        
        return vectors
    
    def _reconstruct_attack_chain(self, vector: Dict, artifacts: Dict) -> Optional[Dict]:
        """Reconstruit une chaîne d'attaque à partir d'un vecteur."""
        chain = {
            "initial_vector": vector["type"],
            "stages": [],
            "timeline": [],
            "confidence": vector["confidence"]
        }
        
        # Stage 1: Initial Access
        chain["stages"].append({
            "stage": "Initial Access",
            "mitre_tactic": "TA0001",
            "artifacts": vector["artifacts"],
            "timestamp": self._extract_earliest_timestamp(vector["artifacts"])
        })
        
        # Recherche des stages suivants basés sur les artefacts
        subsequent_stages = self._find_subsequent_stages(vector, artifacts)
        chain["stages"].extend(subsequent_stages)
        
        return chain if len(chain["stages"]) > 1 else None
    
    def _map_to_mitre_attack(self, attack_chains: List[Dict]) -> Dict:
        """Mappe les chaînes d'attaque au framework MITRE ATT&CK."""
        mapping = {
            "techniques": [],
            "tactics": set(),
            "confidence_score": 0.0
        }
        
        for chain in attack_chains:
            for stage in chain["stages"]:
                # Identification automatique des techniques
                techniques = self._identify_mitre_techniques(stage)
                mapping["techniques"].extend(techniques)
                
                if "mitre_tactic" in stage:
                    mapping["tactics"].add(stage["mitre_tactic"])
        
        mapping["tactics"] = list(mapping["tactics"])
        mapping["confidence_score"] = np.mean([chain["confidence"] for chain in attack_chains])
        
        return mapping
    
    def analyze_temporal_correlations(self, timeline_data: Dict) -> Dict:
        """Analyse les corrélations temporelles entre événements."""
        print("⏰ Analyse des corrélations temporelles...")
        
        events = timeline_data.get('events', [])
        correlations = []
        
        # Recherche de clusters temporels
        time_clusters = self._identify_time_clusters(events)
        
        for cluster in time_clusters:
            correlation = {
                "cluster_id": cluster["id"],
                "time_window": cluster["time_window"],
                "event_count": len(cluster["events"]),
                "correlation_strength": cluster["correlation_strength"],
                "suspicious_patterns": self._analyze_cluster_patterns(cluster["events"])
            }
            correlations.append(correlation)
        
        results = {
            "temporal_correlations": correlations,
            "anomalous_time_windows": self._detect_anomalous_windows(events),
            "activity_baseline": self._establish_activity_baseline(events),
            "analysis_timestamp": datetime.now().isoformat()
        }
        
        # Sauvegarde
        output_file = self.behavioral_dir / "temporal_correlations.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        return results
    
    def _identify_time_clusters(self, events: List[Dict]) -> List[Dict]:
        """Identifie les clusters d'événements dans le temps."""
        clusters = []
        sorted_events = sorted(events, key=lambda x: x.get('timestamp', ''))
        
        current_cluster = []
        cluster_threshold = timedelta(minutes=30)  # 30 minutes
        
        for i, event in enumerate(sorted_events):
            if not current_cluster:
                current_cluster.append(event)
                continue
            
            # Calculer la différence temporelle
            try:
                current_time = datetime.fromisoformat(event.get('timestamp', ''))
                last_time = datetime.fromisoformat(current_cluster[-1].get('timestamp', ''))
                
                if current_time - last_time <= cluster_threshold:
                    current_cluster.append(event)
                else:
                    # Finaliser le cluster actuel
                    if len(current_cluster) > 2:
                        clusters.append({
                            "id": len(clusters),
                            "events": current_cluster.copy(),
                            "time_window": {
                                "start": current_cluster[0].get('timestamp'),
                                "end": current_cluster[-1].get('timestamp')
                            },
                            "correlation_strength": len(current_cluster) / 10.0
                        })
                    current_cluster = [event]
            except:
                continue
        
        # Finaliser le dernier cluster
        if len(current_cluster) > 2:
            clusters.append({
                "id": len(clusters),
                "events": current_cluster,
                "time_window": {
                    "start": current_cluster[0].get('timestamp'),
                    "end": current_cluster[-1].get('timestamp')
                },
                "correlation_strength": len(current_cluster) / 10.0
            })
        
        return clusters
    
    def _calculate_behavioral_risk(self, anomalies: List[Dict]) -> float:
        """Calcule un score de risque comportemental."""
        if not anomalies:
            return 0.0
        
        severity_weights = {
            "LOW": 0.2,
            "MEDIUM": 0.5,
            "HIGH": 0.8,
            "CRITICAL": 1.0
        }
        
        total_score = sum(severity_weights.get(anomaly.get('severity', 'LOW'), 0.2) 
                         for anomaly in anomalies)
        
        # Normaliser sur 100
        return min(total_score * 10, 100.0)
    
    def generate_behavioral_report(self, all_results: Dict) -> str:
        """Génère un rapport comportemental détaillé."""
        report_lines = [
            "=" * 80,
            "🧠 RAPPORT D'ANALYSE COMPORTEMENTALE AVANCÉE",
            "=" * 80,
            ""
        ]
        
        if 'user_behavior' in all_results:
            report_lines.extend([
                "👤 ANALYSE COMPORTEMENTALE DES UTILISATEURS",
                "-" * 50
            ])
            
            user_behavior = all_results['user_behavior']
            for username, profile in user_behavior.get('user_profiles', {}).items():
                report_lines.extend([
                    f"Utilisateur: {username}",
                    f"  📁 Patterns d'accès fichiers: {len(profile.get('file_access_patterns', []))}",
                    f"  🌐 Activité réseau: {len(profile.get('network_activity', []))}",
                    f"  ⚠️  Indicateurs de risque: {len(profile.get('risk_indicators', []))}",
                    ""
                ])
        
        if 'attack_chains' in all_results:
            report_lines.extend([
                "🔗 ANALYSE DES CHAÎNES D'ATTAQUE",
                "-" * 50
            ])
            
            attack_data = all_results['attack_chains']
            for i, chain in enumerate(attack_data.get('attack_chains', [])):
                report_lines.extend([
                    f"Chaîne d'attaque #{i+1}:",
                    f"  🎯 Vecteur initial: {chain.get('initial_vector', 'Unknown')}",
                    f"  📊 Étapes détectées: {len(chain.get('stages', []))}",
                    f"  🎲 Confiance: {chain.get('confidence', 0):.2f}",
                    ""
                ])
        
        return "\n".join(report_lines)

    def _analyze_temporal_patterns(self, filesystem_data: Dict) -> List[Dict]:
        """Analyse les patterns temporels d'accès aux fichiers."""
        anomalies = []
        
        # Analyser les accès en dehors des heures de bureau
        if 'file_access' in filesystem_data:
            off_hours_access = []
            for access in filesystem_data['file_access']:
                try:
                    access_time = datetime.fromisoformat(access.get('timestamp', ''))
                    hour = access_time.hour
                    # Considérer 22h-6h comme hors heures de bureau
                    if hour >= 22 or hour <= 6:
                        off_hours_access.append(access)
                except:
                    continue
            
            if len(off_hours_access) > 5:
                anomalies.append({
                    "type": "OFF_HOURS_ACTIVITY",
                    "severity": "MEDIUM",
                    "description": f"Activité en dehors des heures de bureau: {len(off_hours_access)} accès",
                    "count": len(off_hours_access)
                })
        
        return anomalies

    def _calculate_time_span(self, accesses: List[Dict]) -> Dict:
        """Calcule la durée entre le premier et dernier accès."""
        if len(accesses) < 2:
            return {"duration": 0, "unit": "seconds"}
        
        try:
            timestamps = [datetime.fromisoformat(a.get('timestamp', '')) for a in accesses]
            timestamps.sort()
            duration = timestamps[-1] - timestamps[0]
            return {
                "duration": duration.total_seconds(),
                "unit": "seconds",
                "human_readable": str(duration)
            }
        except:
            return {"duration": 0, "unit": "seconds"}

    def _detect_file_access_anomalies(self, accesses: List[Dict]) -> List[str]:
        """Détecte les anomalies dans les accès aux fichiers."""
        anomalies = []
        
        # Accès rapide et massif
        if len(accesses) > 20:
            anomalies.append("RAPID_MASS_ACCESS")
        
        # Accès à des fichiers sensibles
        sensitive_patterns = ['password', 'secret', 'private', 'confidential']
        for access in accesses:
            filename = access.get('file', '').lower()
            if any(pattern in filename for pattern in sensitive_patterns):
                anomalies.append("SENSITIVE_FILE_ACCESS")
                break
        
        return anomalies

    def _extract_earliest_timestamp(self, artifacts: List[Dict]) -> str:
        """Extrait le timestamp le plus ancien d'une liste d'artefacts."""
        timestamps = []
        for artifact in artifacts:
            if 'timestamp' in artifact:
                try:
                    timestamps.append(datetime.fromisoformat(artifact['timestamp']))
                except:
                    continue
        
        return min(timestamps).isoformat() if timestamps else datetime.now().isoformat()

    def _find_subsequent_stages(self, vector: Dict, artifacts: Dict) -> List[Dict]:
        """Trouve les étapes suivantes d'une attaque."""
        stages = []
        
        # Stage 2: Execution (exemple basique)
        if 'process_artifacts' in artifacts:
            execution_artifacts = [p for p in artifacts['process_artifacts']
                                 if 'malicious' in p.get('classification', '')]
            if execution_artifacts:
                stages.append({
                    "stage": "Execution",
                    "mitre_tactic": "TA0002",
                    "artifacts": execution_artifacts,
                    "timestamp": self._extract_earliest_timestamp(execution_artifacts)
                })
        
        # Stage 3: Persistence
        if 'persistence_artifacts' in artifacts:
            stages.append({
                "stage": "Persistence",
                "mitre_tactic": "TA0003",
                "artifacts": artifacts['persistence_artifacts'],
                "timestamp": self._extract_earliest_timestamp(artifacts['persistence_artifacts'])
            })
        
        return stages

    def _identify_mitre_techniques(self, stage: Dict) -> List[Dict]:
        """Identifie les techniques MITRE ATT&CK d'une étape."""
        techniques = []
        
        for artifact in stage.get('artifacts', []):
            # Recherche de correspondances avec les TTPs connus
            for technique_id, technique_data in self.mitre_ttps.items():
                for indicator in technique_data['indicators']:
                    artifact_desc = artifact.get('description', '').lower()
                    if indicator.replace('_', ' ') in artifact_desc:
                        techniques.append({
                            "technique_id": technique_id,
                            "technique_name": technique_data['name'],
                            "tactic": technique_data['tactic'],
                            "confidence": 0.7,
                            "supporting_artifact": artifact
                        })
        
        return techniques

    def _analyze_cluster_patterns(self, events: List[Dict]) -> List[str]:
        """Analyse les patterns suspects dans un cluster d'événements."""
        patterns = []
        
        # Pattern: Beaucoup d'événements de même type
        event_types = {}
        for event in events:
            event_type = event.get('type', 'unknown')
            event_types[event_type] = event_types.get(event_type, 0) + 1
        
        for event_type, count in event_types.items():
            if count > len(events) * 0.7:  # Plus de 70% du même type
                patterns.append(f"REPETITIVE_{event_type.upper()}")
        
        # Pattern: Escalade de privilèges
        privilege_keywords = ['admin', 'root', 'system', 'privilege']
        privilege_events = [e for e in events 
                          if any(kw in e.get('description', '').lower() 
                                for kw in privilege_keywords)]
        if len(privilege_events) > 2:
            patterns.append("PRIVILEGE_ESCALATION_SEQUENCE")
        
        return patterns

    def _detect_anomalous_windows(self, events: List[Dict]) -> List[Dict]:
        """Détecte les fenêtres temporelles anormales."""
        anomalous_windows = []
        
        # Grouper les événements par heure
        hourly_counts = {}
        for event in events:
            try:
                timestamp = datetime.fromisoformat(event.get('timestamp', ''))
                hour_key = timestamp.strftime('%Y-%m-%d %H:00')
                hourly_counts[hour_key] = hourly_counts.get(hour_key, 0) + 1
            except:
                continue
        
        # Calculer la moyenne et l'écart-type
        if hourly_counts:
            counts = list(hourly_counts.values())
            mean_count = np.mean(counts)
            std_count = np.std(counts)
            
            # Détecter les heures avec une activité anormalement élevée
            for hour, count in hourly_counts.items():
                if count > mean_count + 2 * std_count:  # 2 écarts-types au-dessus
                    anomalous_windows.append({
                        "time_window": hour,
                        "event_count": count,
                        "baseline_mean": mean_count,
                        "anomaly_score": (count - mean_count) / std_count if std_count > 0 else 0
                    })
        
        return anomalous_windows

    def _establish_activity_baseline(self, events: List[Dict]) -> Dict:
        """Établit une baseline d'activité normale."""
        baseline = {
            "total_events": len(events),
            "events_per_hour": {},
            "events_per_day": {},
            "common_event_types": {}
        }
        
        # Analyse par heure
        hourly_counts = {}
        daily_counts = {}
        event_type_counts = {}
        
        for event in events:
            try:
                timestamp = datetime.fromisoformat(event.get('timestamp', ''))
                hour = timestamp.hour
                day = timestamp.strftime('%A')
                event_type = event.get('type', 'unknown')
                
                hourly_counts[hour] = hourly_counts.get(hour, 0) + 1
                daily_counts[day] = daily_counts.get(day, 0) + 1
                event_type_counts[event_type] = event_type_counts.get(event_type, 0) + 1
            except:
                continue
        
        baseline["events_per_hour"] = hourly_counts
        baseline["events_per_day"] = daily_counts
        baseline["common_event_types"] = event_type_counts
        
        return baseline

    def _assess_attack_complexity(self, attack_chains: List[Dict]) -> Dict:
        """Évalue la complexité des chaînes d'attaque."""
        if not attack_chains:
            return {"complexity_level": "NONE", "score": 0}
        
        complexity_factors = {
            "chain_length": 0,
            "technique_diversity": 0,
            "infrastructure_complexity": 0
        }
        
        # Analyse de la longueur moyenne des chaînes
        avg_chain_length = sum(len(chain.get('stages', [])) for chain in attack_chains) / len(attack_chains)
        complexity_factors["chain_length"] = min(avg_chain_length / 5.0, 1.0)  # Normaliser sur 5 étapes max
        
        # Diversité des techniques
        all_techniques = set()
        for chain in attack_chains:
            for stage in chain.get('stages', []):
                stage_type = stage.get('stage', '')
                if stage_type:
                    all_techniques.add(stage_type)
        
        complexity_factors["technique_diversity"] = min(len(all_techniques) / 10.0, 1.0)  # Normaliser sur 10 techniques
        
        # Score global de complexité
        overall_complexity = sum(complexity_factors.values()) / len(complexity_factors)
        
        complexity_level = "LOW"
        if overall_complexity >= 0.7:
            complexity_level = "HIGH"
        elif overall_complexity >= 0.4:
            complexity_level = "MEDIUM"
        
        return {
            "complexity_level": complexity_level,
            "score": overall_complexity,
            "factors": complexity_factors
        }

    def _analyze_attribution(self, artifacts: Dict) -> Dict:
        """Analyse les indicateurs d'attribution."""
        attribution_indicators = {
            "geographic_indicators": [],
            "linguistic_artifacts": [],
            "infrastructure_patterns": [],
            "behavioral_signatures": []
        }
        
        # Analyse géographique basée sur les adresses IP
        if 'network_artifacts' in artifacts:
            for artifact in artifacts['network_artifacts']:
                if 'ip' in artifact:
                    # Simulation d'analyse géographique
                    attribution_indicators["geographic_indicators"].append({
                        "ip": artifact['ip'],
                        "estimated_location": "Analysis Required",
                        "confidence": 0.3
                    })
        
        # Analyse linguistique
        if 'text_artifacts' in artifacts:
            for artifact in artifacts['text_artifacts']:
                content = artifact.get('content', '').lower()
                # Détection basique de langues
                if any(keyword in content for keyword in ['привет', 'здравствуй', 'спасибо']):
                    attribution_indicators["linguistic_artifacts"].append("Russian Language")
                elif any(keyword in content for keyword in ['你好', '谢谢', '再见']):
                    attribution_indicators["linguistic_artifacts"].append("Chinese Language")
        
        return attribution_indicators
