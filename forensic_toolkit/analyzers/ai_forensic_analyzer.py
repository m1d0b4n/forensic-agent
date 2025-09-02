#!/usr/bin/env python3
"""
Module d'analyse par Intelligence Artificielle
==============================================
"""

import json
import re
from pathlib import Path
from collections import Counter
from datetime import datetime

class AIForensicAnalyzer:
    """Analyseur forensique utilisant l'IA pour la corrélation et la détection."""
    
    def __init__(self, analysis_results, output_dir):
        self.analysis_results = analysis_results
        self.output_dir = Path(output_dir)
        self.ai_dir = self.output_dir / "ai_analysis"
        self.ai_dir.mkdir(parents=True, exist_ok=True)
    
    def run_ai_analysis(self):
        """Lance l'analyse IA complète."""
        print("🤖 Analyse par Intelligence Artificielle...")
        
        ai_results = {
            'threat_scoring': self._calculate_threat_score(),
            'attack_timeline': self._reconstruct_attack_timeline(),
            'ioc_correlation': self._correlate_indicators(),
            'risk_assessment': self._assess_risk_level(),
            'recommendations': self._generate_recommendations(),
            'attack_classification': self._classify_attack_type()
        }
        
        # Sauvegarder les résultats
        ai_file = self.ai_dir / "ai_analysis_results.json"
        with open(ai_file, 'w') as f:
            json.dump(ai_results, f, indent=2)
        
        return ai_results
    
    def _calculate_threat_score(self):
        """Calcule un score de menace basé sur les IoCs détectés."""
        score = 0
        factors = []
        
        # Fichiers supprimés
        if self.analysis_results.get('deleted_files_recovered'):
            score += 30
            factors.append("Fichiers supprimés détectés (+30)")
        
        # Clés EFS
        if 'efs' in str(self.analysis_results).lower():
            score += 40
            factors.append("Clés de chiffrement EFS (+40)")
        
        # Fichiers suspects
        if self.analysis_results.get('suspicious_files'):
            count = len(self.analysis_results['suspicious_files'])
            score += min(count * 5, 25)
            factors.append(f"Fichiers suspects: {count} (+{min(count * 5, 25)})")
        
        # Traces réseau
        if self.analysis_results.get('network_traces'):
            count = len(self.analysis_results['network_traces'])
            if count > 20:
                score += 20
                factors.append("Activité réseau intensive (+20)")
        
        # Tâches planifiées
        if self.analysis_results.get('scheduled_tasks'):
            score += 15
            factors.append("Tâches planifiées détectées (+15)")
        
        # Malware avancé
        if self.analysis_results.get('advanced_malware'):
            yara_matches = self.analysis_results['advanced_malware'].get('yara_matches', [])
            if yara_matches:
                score += 50
                factors.append("Signatures malware YARA (+50)")
        
        threat_level = "FAIBLE"
        if score >= 70:
            threat_level = "CRITIQUE"
        elif score >= 50:
            threat_level = "ÉLEVÉ"
        elif score >= 30:
            threat_level = "MOYEN"
        
        return {
            'score': score,
            'level': threat_level,
            'factors': factors
        }
    
    def _reconstruct_attack_timeline(self):
        """Reconstruit la timeline de l'attaque."""
        events = []
        
        # Analyser les timestamps des fichiers supprimés
        if 'timeline_entries' in self.analysis_results:
            timeline_data = self.analysis_results['timeline_entries']
            
            # Détecter les patterns d'activité suspecte
            suspicious_patterns = [
                'EFS-key',
                'temp',
                'appdata',
                'roaming'
            ]
            
            for entry in timeline_data:
                for pattern in suspicious_patterns:
                    if pattern.lower() in entry.lower():
                        events.append({
                            'timestamp': self._extract_timestamp(entry),
                            'event': entry,
                            'suspicion_level': 'HIGH'
                        })
                        break
        
        # Trier par timestamp
        events.sort(key=lambda x: x.get('timestamp', ''))
        
        return events
    
    def _correlate_indicators(self):
        """Corrèle les indicateurs de compromission."""
        correlations = []
        
        # Corrélation fichiers suspects + tâches planifiées
        if (self.analysis_results.get('suspicious_files') and 
            self.analysis_results.get('scheduled_tasks')):
            correlations.append({
                'type': 'PERSISTENCE',
                'description': 'Fichiers suspects avec tâches planifiées',
                'risk': 'HIGH',
                'recommendation': 'Investigation approfondie de la persistence'
            })
        
        # Corrélation EFS + données chiffrées
        if 'efs' in str(self.analysis_results).lower():
            correlations.append({
                'type': 'DATA_ENCRYPTION',
                'description': 'Activité de chiffrement détectée',
                'risk': 'MEDIUM',
                'recommendation': 'Vérifier l\'intégrité des données sensibles'
            })
        
        # Corrélation activité réseau + malware
        if (self.analysis_results.get('network_traces') and 
            self.analysis_results.get('suspicious_files')):
            correlations.append({
                'type': 'C2_COMMUNICATION',
                'description': 'Communication réseau avec fichiers suspects',
                'risk': 'HIGH',
                'recommendation': 'Analyser les communications externes'
            })
        
        return correlations
    
    def _assess_risk_level(self):
        """Évalue le niveau de risque global."""
        threat_score = self._calculate_threat_score()
        
        risk_factors = {
            'data_theft': False,
            'system_compromise': False,
            'lateral_movement': False,
            'persistence': False,
            'encryption': False
        }
        
        # Analyser les indicateurs
        if self.analysis_results.get('deleted_files_recovered'):
            risk_factors['data_theft'] = True
        
        if self.analysis_results.get('suspicious_files'):
            risk_factors['system_compromise'] = True
        
        if self.analysis_results.get('scheduled_tasks'):
            risk_factors['persistence'] = True
        
        if 'efs' in str(self.analysis_results).lower():
            risk_factors['encryption'] = True
        
        active_factors = sum(risk_factors.values())
        
        overall_risk = "FAIBLE"
        if active_factors >= 4:
            overall_risk = "CRITIQUE"
        elif active_factors >= 3:
            overall_risk = "ÉLEVÉ"
        elif active_factors >= 2:
            overall_risk = "MOYEN"
        
        return {
            'overall_risk': overall_risk,
            'threat_score': threat_score['score'],
            'active_factors': active_factors,
            'risk_factors': risk_factors
        }
    
    def _generate_recommendations(self):
        """Génère des recommandations basées sur l'analyse IA."""
        recommendations = []
        
        threat_score = self._calculate_threat_score()
        
        if threat_score['score'] >= 50:
            recommendations.extend([
                "🚨 URGENCE: Isoler immédiatement le système du réseau",
                "🔍 Effectuer une analyse mémoire approfondie",
                "🛡️ Vérifier l'intégrité de tous les systèmes connectés"
            ])
        
        if self.analysis_results.get('advanced_malware', {}).get('yara_matches'):
            recommendations.append("🦠 Exécuter un scan antimalware complet avec signatures mises à jour")
        
        if 'efs' in str(self.analysis_results).lower():
            recommendations.extend([
                "🔐 Auditer toutes les clés de chiffrement EFS",
                "📋 Vérifier l'accès aux données sensibles chiffrées"
            ])
        
        if self.analysis_results.get('network_traces'):
            recommendations.extend([
                "🌐 Analyser les logs de proxy/firewall",
                "📡 Vérifier les connexions externes suspectes"
            ])
        
        # Recommandations générales
        recommendations.extend([
            "📝 Documenter tous les artefacts pour usage légal",
            "🔄 Effectuer une sauvegarde complète avant remediation",
            "👥 Notifier l'équipe de sécurité et la direction"
        ])
        
        return recommendations
    
    def _classify_attack_type(self):
        """Classifie le type d'attaque détecté."""
        attack_indicators = {
            'ransomware': 0,
            'apt': 0,
            'insider_threat': 0,
            'data_theft': 0,
            'malware': 0
        }
        
        # Analyse des indicateurs
        if 'efs' in str(self.analysis_results).lower():
            attack_indicators['ransomware'] += 3
            attack_indicators['data_theft'] += 2
        
        if self.analysis_results.get('scheduled_tasks'):
            attack_indicators['apt'] += 2
            attack_indicators['malware'] += 1
        
        if self.analysis_results.get('deleted_files_recovered'):
            attack_indicators['insider_threat'] += 2
            attack_indicators['data_theft'] += 3
        
        if self.analysis_results.get('network_traces'):
            attack_indicators['apt'] += 2
            attack_indicators['malware'] += 1
        
        if self.analysis_results.get('advanced_malware', {}).get('yara_matches'):
            attack_indicators['malware'] += 4
            attack_indicators['apt'] += 1
        
        # Déterminer le type le plus probable
        most_likely = max(attack_indicators, key=attack_indicators.get)
        confidence = attack_indicators[most_likely]
        
        if confidence < 2:
            return {
                'type': 'UNKNOWN',
                'confidence': 'LOW',
                'score': confidence
            }
        
        confidence_level = "HIGH" if confidence >= 4 else "MEDIUM" if confidence >= 3 else "LOW"
        
        return {
            'type': most_likely.upper(),
            'confidence': confidence_level,
            'score': confidence,
            'all_scores': attack_indicators
        }
    
    def _extract_timestamp(self, entry):
        """Extrait le timestamp d'une entrée de timeline."""
        # Pattern pour extraire la date/heure
        pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
        match = re.search(pattern, entry)
        return match.group(1) if match else ""
    
    def generate_executive_summary(self):
        """Génère un résumé exécutif pour la direction."""
        ai_results = self.run_ai_analysis()
        
        summary = f"""
RÉSUMÉ EXÉCUTIF - ANALYSE FORENSIQUE
===================================

🎯 NIVEAU DE MENACE: {ai_results['threat_scoring']['level']}
📊 SCORE DE RISQUE: {ai_results['threat_scoring']['score']}/100

🔍 TYPE D'ATTAQUE IDENTIFIÉ:
   • Type: {ai_results['attack_classification']['type']}
   • Confiance: {ai_results['attack_classification']['confidence']}

⚠️ FACTEURS DE RISQUE ACTIFS:
   • Compromission système: {'✓' if ai_results['risk_assessment']['risk_factors']['system_compromise'] else '✗'}
   • Vol de données: {'✓' if ai_results['risk_assessment']['risk_factors']['data_theft'] else '✗'}
   • Persistence: {'✓' if ai_results['risk_assessment']['risk_factors']['persistence'] else '✗'}
   • Chiffrement: {'✓' if ai_results['risk_assessment']['risk_factors']['encryption'] else '✗'}

🚨 ACTIONS RECOMMANDÉES:
"""
        
        for i, rec in enumerate(ai_results['recommendations'][:5], 1):
            summary += f"   {i}. {rec}\n"
        
        summary += f"\n📅 Analyse effectuée le: {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}"
        
        # Sauvegarder le résumé
        exec_file = self.ai_dir / "executive_summary.txt"
        with open(exec_file, 'w', encoding='utf-8') as f:
            f.write(summary)
        
        return summary
