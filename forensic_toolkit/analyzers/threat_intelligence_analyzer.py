#!/usr/bin/env python3
"""
Analyseur de Threat Intelligence et Attribution
===============================================

Module d'analyse de threat intelligence utilisant des bases de données
d'IoCs (Indicators of Compromise) et techniques d'attribution avancées.

Fonctionnalités:
- Corrélation avec les bases de données de threat intelligence
- Attribution d'attaques via signatures comportementales
- Analyse géopolitique et contextuelle
- Scoring de menaces basé sur l'intelligence externe
"""

import os
import json
import requests
import hashlib
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import re
import time

class ThreatIntelligenceAnalyzer:
    """Analyseur de threat intelligence et attribution d'attaques."""
    
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.threat_intel_dir = self.output_dir / "threat_intelligence"
        self.threat_intel_dir.mkdir(parents=True, exist_ok=True)
        
        # Bases de données de threat intelligence (simulées pour démo)
        self.threat_feeds = {
            "known_apt_groups": {
                "APT1": {
                    "country": "China",
                    "techniques": ["T1566.001", "T1190", "T1078"],
                    "malware_families": ["PoisonIvy", "Gh0st"],
                    "target_sectors": ["Government", "Technology"],
                    "signatures": ["specific_registry_keys", "unique_file_names"]
                },
                "APT28": {
                    "country": "Russia", 
                    "techniques": ["T1566.002", "T1055", "T1083"],
                    "malware_families": ["X-Agent", "Sofacy"],
                    "target_sectors": ["Military", "Government"],
                    "signatures": ["fancy_bear_indicators", "military_spearphishing"]
                },
                "Lazarus": {
                    "country": "North Korea",
                    "techniques": ["T1566.001", "T1140", "T1027"],
                    "malware_families": ["WannaCry", "BISTROMATH"],
                    "target_sectors": ["Financial", "Cryptocurrency"],
                    "signatures": ["hidden_cobra_tools", "financial_targeting"]
                }
            },
            "malware_signatures": {
                "d41d8cd98f00b204e9800998ecf8427e": {
                    "name": "EmptyFile_Test",
                    "family": "Test",
                    "threat_level": "LOW"
                },
                # Ajout de signatures réelles d'exemple
                "5e33c9e2e3d8e1c6e7b6e1a4b2f3c7d8": {
                    "name": "Generic_Trojan",
                    "family": "Trojan",
                    "threat_level": "HIGH"
                }
            },
            "ip_reputation": {
                "192.168.1.1": {
                    "reputation": "CLEAN",
                    "country": "Private",
                    "threat_types": []
                },
                "10.0.0.1": {
                    "reputation": "SUSPICIOUS",
                    "country": "Unknown",
                    "threat_types": ["C2_COMMUNICATION"]
                }
            }
        }
        
        # Patterns d'attribution géopolitique
        self.geopolitical_indicators = {
            "china_apt": {
                "timezone_patterns": ["UTC+8"],
                "language_artifacts": ["zh-CN", "chinese_strings"],
                "target_patterns": ["intellectual_property", "government_secrets"],
                "infrastructure_patterns": ["dynamic_dns", "compromised_websites"]
            },
            "russia_apt": {
                "timezone_patterns": ["UTC+3", "UTC+4"],
                "language_artifacts": ["ru-RU", "cyrillic_strings"],
                "target_patterns": ["election_systems", "military_networks"],
                "infrastructure_patterns": ["bulletproof_hosting", "tor_networks"]
            },
            "north_korea_apt": {
                "timezone_patterns": ["UTC+9"],
                "language_artifacts": ["ko-KR", "korean_strings"],
                "target_patterns": ["financial_systems", "cryptocurrency"],
                "infrastructure_patterns": ["compromised_infrastructure", "proxy_chains"]
            }
        }
    
    def analyze_threat_intelligence(self, all_artifacts: Dict) -> Dict:
        """Analyse de threat intelligence complète."""
        print("🕵️ Analyse de threat intelligence...")
        
        results = {
            "ioc_analysis": self._analyze_iocs(all_artifacts),
            "apt_attribution": self._analyze_apt_attribution(all_artifacts),
            "malware_intelligence": self._analyze_malware_intelligence(all_artifacts),
            "geopolitical_analysis": self._analyze_geopolitical_context(all_artifacts),
            "threat_scoring": self._calculate_threat_score(all_artifacts),
            "analysis_timestamp": datetime.now().isoformat()
        }
        
        # Enrichissement avec des données externes (simulé)
        results["external_intelligence"] = self._enrich_with_external_intel(results)
        
        # Sauvegarde
        output_file = self.threat_intel_dir / "threat_intelligence_analysis.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        return results
    
    def _analyze_iocs(self, artifacts: Dict) -> Dict:
        """Analyse des indicateurs de compromission."""
        ioc_results = {
            "hash_matches": [],
            "ip_matches": [],
            "domain_matches": [],
            "file_matches": [],
            "total_iocs": 0
        }
        
        # Analyse des hashs de fichiers
        if 'file_hashes' in artifacts:
            for file_hash in artifacts['file_hashes']:
                hash_value = file_hash.get('sha256', '')
                if hash_value in self.threat_feeds['malware_signatures']:
                    threat_data = self.threat_feeds['malware_signatures'][hash_value]
                    ioc_results["hash_matches"].append({
                        "hash": hash_value,
                        "file": file_hash.get('file', 'unknown'),
                        "threat_data": threat_data,
                        "confidence": 0.95
                    })
        
        # Analyse des adresses IP
        if 'network_connections' in artifacts:
            for connection in artifacts['network_connections']:
                dst_ip = connection.get('dst_ip', '')
                if dst_ip in self.threat_feeds['ip_reputation']:
                    rep_data = self.threat_feeds['ip_reputation'][dst_ip]
                    if rep_data['reputation'] != 'CLEAN':
                        ioc_results["ip_matches"].append({
                            "ip": dst_ip,
                            "connection": connection,
                            "reputation_data": rep_data,
                            "confidence": 0.8
                        })
        
        ioc_results["total_iocs"] = (len(ioc_results["hash_matches"]) + 
                                   len(ioc_results["ip_matches"]) +
                                   len(ioc_results["domain_matches"]) +
                                   len(ioc_results["file_matches"]))
        
        return ioc_results
    
    def _analyze_apt_attribution(self, artifacts: Dict) -> Dict:
        """Analyse d'attribution aux groupes APT."""
        attribution_scores = {}
        
        for apt_group, apt_data in self.threat_feeds['known_apt_groups'].items():
            score = 0.0
            matching_indicators = []
            
            # Score basé sur les techniques MITRE ATT&CK
            if 'mitre_techniques' in artifacts:
                user_techniques = set(artifacts['mitre_techniques'])
                apt_techniques = set(apt_data['techniques'])
                technique_overlap = len(user_techniques.intersection(apt_techniques))
                if technique_overlap > 0:
                    score += technique_overlap * 0.3
                    matching_indicators.append(f"MITRE techniques: {technique_overlap} matches")
            
            # Score basé sur les familles de malware
            if 'malware_families' in artifacts:
                user_families = set(artifacts['malware_families'])
                apt_families = set(apt_data['malware_families'])
                family_overlap = len(user_families.intersection(apt_families))
                if family_overlap > 0:
                    score += family_overlap * 0.4
                    matching_indicators.append(f"Malware families: {family_overlap} matches")
            
            # Score basé sur les secteurs ciblés
            if 'target_context' in artifacts:
                user_sector = artifacts['target_context'].get('sector', '')
                if user_sector in apt_data['target_sectors']:
                    score += 0.2
                    matching_indicators.append(f"Target sector match: {user_sector}")
            
            # Score basé sur les signatures comportementales
            if 'behavioral_signatures' in artifacts:
                user_signatures = set(artifacts['behavioral_signatures'])
                apt_signatures = set(apt_data['signatures'])
                signature_overlap = len(user_signatures.intersection(apt_signatures))
                if signature_overlap > 0:
                    score += signature_overlap * 0.1
                    matching_indicators.append(f"Behavioral signatures: {signature_overlap} matches")
            
            if score > 0:
                attribution_scores[apt_group] = {
                    "score": min(score, 1.0),  # Cap à 1.0
                    "confidence": self._calculate_attribution_confidence(score),
                    "matching_indicators": matching_indicators,
                    "country": apt_data['country']
                }
        
        # Tri par score décroissant
        sorted_attributions = sorted(attribution_scores.items(), 
                                   key=lambda x: x[1]['score'], 
                                   reverse=True)
        
        return {
            "apt_attributions": dict(sorted_attributions),
            "most_likely_group": sorted_attributions[0] if sorted_attributions else None,
            "attribution_confidence": sorted_attributions[0][1]['confidence'] if sorted_attributions else "NONE"
        }
    
    def _analyze_malware_intelligence(self, artifacts: Dict) -> Dict:
        """Analyse de l'intelligence sur les malwares."""
        malware_intel = {
            "detected_families": [],
            "threat_campaigns": [],
            "evolution_analysis": {},
            "countermeasures": []
        }
        
        # Détection des familles de malware
        if 'malware_detections' in artifacts:
            for detection in artifacts['malware_detections']:
                family = detection.get('family', 'Unknown')
                if family != 'Unknown':
                    malware_intel["detected_families"].append({
                        "family": family,
                        "variant": detection.get('variant', 'Unknown'),
                        "confidence": detection.get('confidence', 0.5),
                        "first_seen": detection.get('timestamp', ''),
                        "capabilities": self._get_malware_capabilities(family)
                    })
        
        # Analyse des campagnes de menaces
        malware_intel["threat_campaigns"] = self._identify_threat_campaigns(artifacts)
        
        # Contre-mesures recommandées
        malware_intel["countermeasures"] = self._recommend_countermeasures(malware_intel)
        
        return malware_intel
    
    def _analyze_geopolitical_context(self, artifacts: Dict) -> Dict:
        """Analyse du contexte géopolitique."""
        geopolitical_analysis = {
            "regional_indicators": {},
            "timezone_analysis": {},
            "language_artifacts": [],
            "geopolitical_score": 0.0
        }
        
        # Analyse des indicateurs par région
        for region, indicators in self.geopolitical_indicators.items():
            region_score = 0.0
            matching_indicators = []
            
            # Analyse des fuseaux horaires
            if 'activity_timeline' in artifacts:
                activity_hours = self._extract_activity_hours(artifacts['activity_timeline'])
                for tz in indicators['timezone_patterns']:
                    if self._matches_timezone_pattern(activity_hours, tz):
                        region_score += 0.3
                        matching_indicators.append(f"Timezone pattern: {tz}")
            
            # Analyse des artefacts linguistiques
            if 'language_artifacts' in artifacts:
                user_languages = artifacts['language_artifacts']
                for lang in indicators['language_artifacts']:
                    if lang in user_languages:
                        region_score += 0.2
                        matching_indicators.append(f"Language artifact: {lang}")
            
            # Analyse des patterns de ciblage
            if 'target_analysis' in artifacts:
                target_types = artifacts['target_analysis'].get('types', [])
                for target_pattern in indicators['target_patterns']:
                    if any(target_pattern in target_type for target_type in target_types):
                        region_score += 0.3
                        matching_indicators.append(f"Target pattern: {target_pattern}")
            
            # Analyse de l'infrastructure
            if 'infrastructure_analysis' in artifacts:
                infra_types = artifacts['infrastructure_analysis'].get('types', [])
                for infra_pattern in indicators['infrastructure_patterns']:
                    if any(infra_pattern in infra_type for infra_type in infra_types):
                        region_score += 0.2
                        matching_indicators.append(f"Infrastructure pattern: {infra_pattern}")
            
            if region_score > 0:
                geopolitical_analysis["regional_indicators"][region] = {
                    "score": min(region_score, 1.0),
                    "confidence": self._calculate_geopolitical_confidence(region_score),
                    "matching_indicators": matching_indicators
                }
        
        # Score géopolitique global
        if geopolitical_analysis["regional_indicators"]:
            max_score = max(data["score"] for data in geopolitical_analysis["regional_indicators"].values())
            geopolitical_analysis["geopolitical_score"] = max_score
        
        return geopolitical_analysis
    
    def _calculate_threat_score(self, artifacts: Dict) -> Dict:
        """Calcule un score de menace basé sur l'intelligence."""
        threat_components = {
            "ioc_severity": 0.0,
            "apt_likelihood": 0.0,
            "malware_sophistication": 0.0,
            "geopolitical_risk": 0.0
        }
        
        # Score basé sur les IoCs
        if 'ioc_matches' in artifacts:
            high_severity_iocs = sum(1 for ioc in artifacts['ioc_matches'] 
                                   if ioc.get('severity', 'LOW') == 'HIGH')
            threat_components["ioc_severity"] = min(high_severity_iocs * 0.2, 1.0)
        
        # Score APT
        if 'apt_attribution' in artifacts and artifacts['apt_attribution'].get('most_likely_group'):
            apt_score = artifacts['apt_attribution']['most_likely_group'][1]['score']
            threat_components["apt_likelihood"] = apt_score
        
        # Score de sophistication malware
        if 'malware_analysis' in artifacts:
            sophistication_indicators = artifacts['malware_analysis'].get('sophistication_score', 0)
            threat_components["malware_sophistication"] = min(sophistication_indicators / 10.0, 1.0)
        
        # Score géopolitique
        if 'geopolitical_analysis' in artifacts:
            threat_components["geopolitical_risk"] = artifacts['geopolitical_analysis'].get('geopolitical_score', 0)
        
        # Score global pondéré
        weights = {
            "ioc_severity": 0.3,
            "apt_likelihood": 0.4,
            "malware_sophistication": 0.2,
            "geopolitical_risk": 0.1
        }
        
        overall_score = sum(threat_components[component] * weights[component] 
                          for component in threat_components)
        
        return {
            "overall_threat_score": overall_score * 100,  # Sur 100
            "threat_level": self._categorize_threat_level(overall_score),
            "component_scores": threat_components,
            "confidence": self._calculate_overall_confidence(threat_components)
        }
    
    def _enrich_with_external_intel(self, results: Dict) -> Dict:
        """Enrichit avec des données de threat intelligence externes (simulé)."""
        external_intel = {
            "osint_sources": [],
            "commercial_feeds": [],
            "government_advisories": [],
            "enrichment_timestamp": datetime.now().isoformat()
        }
        
        # Simulation d'enrichissement OSINT
        if results.get('apt_attribution', {}).get('most_likely_group'):
            apt_group = results['apt_attribution']['most_likely_group'][0]
            external_intel["osint_sources"].append({
                "source": "MITRE ATT&CK",
                "group": apt_group,
                "last_activity": "2024-08-15",
                "recent_campaigns": ["Operation CloudHopper", "APT1 Resurgence"],
                "threat_level": "HIGH"
            })
        
        # Simulation d'alertes gouvernementales
        external_intel["government_advisories"].append({
            "source": "CISA",
            "advisory_id": "AA24-242A",
            "title": "Advanced Persistent Threat Activity",
            "relevance_score": 0.7,
            "url": "https://www.cisa.gov/news-events/cybersecurity-advisories"
        })
        
        return external_intel
    
    def generate_threat_intelligence_report(self, results: Dict) -> str:
        """Génère un rapport de threat intelligence."""
        report_lines = [
            "=" * 80,
            "🕵️ RAPPORT DE THREAT INTELLIGENCE",
            "=" * 80,
            ""
        ]
        
        # Section IoCs
        if 'ioc_analysis' in results:
            ioc_data = results['ioc_analysis']
            report_lines.extend([
                "🎯 INDICATEURS DE COMPROMISSION (IoCs)",
                "-" * 50,
                f"Total IoCs détectés: {ioc_data.get('total_iocs', 0)}",
                f"Correspondances de hashs: {len(ioc_data.get('hash_matches', []))}",
                f"Correspondances d'IPs: {len(ioc_data.get('ip_matches', []))}",
                ""
            ])
        
        # Section Attribution APT
        if 'apt_attribution' in results:
            apt_data = results['apt_attribution']
            if apt_data.get('most_likely_group'):
                group_name, group_data = apt_data['most_likely_group']
                report_lines.extend([
                    "🏴 ATTRIBUTION APT",
                    "-" * 50,
                    f"Groupe le plus probable: {group_name}",
                    f"Pays d'origine: {group_data.get('country', 'Unknown')}",
                    f"Score de confiance: {group_data.get('confidence', 'LOW')}",
                    f"Score d'attribution: {group_data.get('score', 0):.2f}",
                    ""
                ])
        
        # Section Score de menace
        if 'threat_scoring' in results:
            threat_data = results['threat_scoring']
            report_lines.extend([
                "📊 ÉVALUATION DE LA MENACE",
                "-" * 50,
                f"Score global: {threat_data.get('overall_threat_score', 0):.1f}/100",
                f"Niveau de menace: {threat_data.get('threat_level', 'UNKNOWN')}",
                f"Confiance globale: {threat_data.get('confidence', 'LOW')}",
                ""
            ])
        
        return "\n".join(report_lines)
    
    # Méthodes utilitaires
    def _calculate_attribution_confidence(self, score: float) -> str:
        """Calcule le niveau de confiance d'attribution."""
        if score >= 0.8:
            return "HIGH"
        elif score >= 0.5:
            return "MEDIUM"
        elif score >= 0.2:
            return "LOW"
        else:
            return "VERY_LOW"
    
    def _get_malware_capabilities(self, family: str) -> List[str]:
        """Retourne les capacités connues d'une famille de malware."""
        capabilities_db = {
            "Trojan": ["Data theft", "Remote access", "Keylogging"],
            "Ransomware": ["File encryption", "Data exfiltration", "Payment demands"],
            "APT": ["Persistence", "Lateral movement", "Data collection"],
            "Botnet": ["DDoS attacks", "Cryptocurrency mining", "Spam distribution"]
        }
        return capabilities_db.get(family, ["Unknown capabilities"])
    
    def _identify_threat_campaigns(self, artifacts: Dict) -> List[Dict]:
        """Identifie les campagnes de menaces potentielles."""
        campaigns = []
        
        # Campagne basée sur la période d'activité
        if 'timeline_data' in artifacts:
            timeline = artifacts['timeline_data']
            if len(timeline.get('events', [])) > 100:  # Activité intense
                campaigns.append({
                    "name": "High Volume Activity Campaign",
                    "type": "MASS_INTRUSION",
                    "confidence": 0.6,
                    "timeframe": "Recent",
                    "characteristics": ["High event volume", "Automated behavior"]
                })
        
        return campaigns
    
    def _recommend_countermeasures(self, malware_intel: Dict) -> List[str]:
        """Recommande des contre-mesures basées sur l'intelligence malware."""
        countermeasures = [
            "🛡️ Mise à jour immédiate des signatures antivirus",
            "🔒 Isolation des systèmes compromis",
            "📋 Audit complet des accès privilégiés",
            "🌐 Analyse du trafic réseau sortant",
            "💾 Sauvegarde sécurisée des données critiques"
        ]
        
        # Contre-mesures spécifiques aux familles détectées
        for family_data in malware_intel.get('detected_families', []):
            family = family_data.get('family', '')
            if 'Ransomware' in family:
                countermeasures.append("🔐 Vérification de l'intégrité des sauvegardes")
            elif 'Trojan' in family:
                countermeasures.append("🔍 Scan approfondi des processus actifs")
        
        return countermeasures
    
    def _extract_activity_hours(self, timeline: Dict) -> List[int]:
        """Extrait les heures d'activité de la timeline."""
        hours = []
        for event in timeline.get('events', []):
            try:
                timestamp = datetime.fromisoformat(event.get('timestamp', ''))
                hours.append(timestamp.hour)
            except:
                continue
        return hours
    
    def _matches_timezone_pattern(self, activity_hours: List[int], timezone: str) -> bool:
        """Vérifie si les heures d'activité correspondent à un fuseau horaire."""
        # Simulation basique - en réalité, cela nécessiterait une analyse plus sophistiquée
        if not activity_hours:
            return False
        
        # Heures de bureau typiques par timezone
        business_hours = {
            "UTC+8": list(range(9, 18)),  # 9h-18h en Chine
            "UTC+3": list(range(9, 18)),  # 9h-18h en Russie (Moscou)
            "UTC+9": list(range(9, 18))   # 9h-18h en Corée du Nord
        }
        
        if timezone in business_hours:
            target_hours = set(business_hours[timezone])
            activity_set = set(activity_hours)
            overlap = len(target_hours.intersection(activity_set))
            return overlap >= len(target_hours) * 0.5  # 50% de chevauchement
        
        return False
    
    def _calculate_geopolitical_confidence(self, score: float) -> str:
        """Calcule la confiance géopolitique."""
        if score >= 0.7:
            return "HIGH"
        elif score >= 0.4:
            return "MEDIUM"
        elif score >= 0.2:
            return "LOW"
        else:
            return "VERY_LOW"
    
    def _categorize_threat_level(self, score: float) -> str:
        """Catégorise le niveau de menace."""
        if score >= 0.8:
            return "CRITICAL"
        elif score >= 0.6:
            return "HIGH"
        elif score >= 0.4:
            return "MEDIUM"
        elif score >= 0.2:
            return "LOW"
        else:
            return "MINIMAL"
    
    def _calculate_overall_confidence(self, components: Dict) -> str:
        """Calcule la confiance globale."""
        avg_confidence = sum(components.values()) / len(components)
        if avg_confidence >= 0.7:
            return "HIGH"
        elif avg_confidence >= 0.5:
            return "MEDIUM"
        else:
            return "LOW"
