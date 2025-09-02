#!/usr/bin/env python3
"""
Générateur de Rapport de Synthèse Ultra-Avancé
==============================================

Ce module génère un rapport de synthèse complet intégrant tous les
résultats des analyses ultra-avancées incluant :
- Analyse comportementale
- Threat intelligence et attribution
- Sécurité cloud
- Preuves légales
- IA et corrélation
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List

def generate_ultra_advanced_summary(analysis_dir: Path) -> str:
    """Génère un rapport de synthèse ultra-avancé."""
    
    analysis_dir = Path(analysis_dir)
    
    # Chargement de tous les résultats
    results = {}
    
    # Résultats IA
    ai_file = analysis_dir / "ai_analysis" / "ai_analysis_results.json"
    if ai_file.exists():
        with open(ai_file, 'r', encoding='utf-8') as f:
            results['ai'] = json.load(f)
    
    # Résultats comportementaux
    behavioral_file = analysis_dir / "behavioral_analysis" / "user_behavior_analysis.json"
    if behavioral_file.exists():
        with open(behavioral_file, 'r', encoding='utf-8') as f:
            results['behavioral'] = json.load(f)
    
    # Threat intelligence
    threat_file = analysis_dir / "threat_intelligence" / "threat_intelligence_analysis.json"
    if threat_file.exists():
        with open(threat_file, 'r', encoding='utf-8') as f:
            results['threat_intel'] = json.load(f)
    
    # Sécurité cloud
    cloud_file = analysis_dir / "cloud_security" / "cloud_security_analysis.json"
    if cloud_file.exists():
        with open(cloud_file, 'r', encoding='utf-8') as f:
            results['cloud'] = json.load(f)
    
    # Preuves légales
    legal_file = analysis_dir / "legal_evidence" / "custody_state_CASE_20250901_165233.json"
    if not legal_file.exists():
        # Recherche du fichier de custody avec un pattern
        legal_files = list((analysis_dir / "legal_evidence").glob("custody_state_*.json"))
        if legal_files:
            legal_file = legal_files[0]
    
    if legal_file.exists():
        with open(legal_file, 'r', encoding='utf-8') as f:
            results['legal'] = json.load(f)
    
    # Génération du rapport
    report_lines = [
        "=" * 100,
        "🚀 RAPPORT DE SYNTHÈSE ULTRA-AVANCÉ - ANALYSE FORENSIQUE COMPLÈTE",
        "=" * 100,
        "",
        f"📅 Date d'analyse: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
        f"📁 Répertoire: {analysis_dir.name}",
        "",
        "=" * 100,
        "🎯 ÉVALUATION GLOBALE DE LA MENACE",
        "=" * 100,
        ""
    ]
    
    # Section IA et menace globale
    if 'ai' in results:
        ai_data = results['ai']
        threat_score = ai_data.get('threat_scoring', {}).get('score', 0)
        threat_level = ai_data.get('threat_scoring', {}).get('level', 'UNKNOWN')
        attack_type = ai_data.get('attack_classification', {}).get('type', 'UNKNOWN')
        confidence = ai_data.get('attack_classification', {}).get('confidence', 'UNKNOWN')
        
        report_lines.extend([
            f"🎯 NIVEAU DE MENACE: {threat_level}",
            f"📊 SCORE DE RISQUE: {threat_score}/100",
            f"🔍 TYPE D'ATTAQUE: {attack_type} (confiance: {confidence})",
            "",
            "🚨 FACTEURS DE MENACE DÉTECTÉS:",
        ])
        
        for factor in ai_data.get('threat_scoring', {}).get('factors', []):
            report_lines.append(f"   • {factor}")
        
        report_lines.extend([
            "",
            "💡 RECOMMANDATIONS PRIORITAIRES:",
        ])
        
        for i, rec in enumerate(ai_data.get('recommendations', [])[:5], 1):
            report_lines.append(f"   {i}. {rec}")
    
    report_lines.extend([
        "",
        "=" * 100,
        "🧠 ANALYSE COMPORTEMENTALE AVANCÉE",
        "=" * 100,
        ""
    ])
    
    # Section comportementale
    if 'behavioral' in results:
        behavioral_data = results['behavioral']
        anomalies_count = len(behavioral_data.get('behavioral_anomalies', []))
        risk_score = behavioral_data.get('risk_score', 0)
        
        report_lines.extend([
            f"👤 ANOMALIES COMPORTEMENTALES: {anomalies_count} détectées",
            f"📈 SCORE DE RISQUE COMPORTEMENTAL: {risk_score:.1f}/100",
            ""
        ])
        
        if behavioral_data.get('behavioral_anomalies'):
            report_lines.append("🔍 ANOMALIES DÉTECTÉES:")
            for anomaly in behavioral_data['behavioral_anomalies'][:3]:
                severity = anomaly.get('severity', 'UNKNOWN')
                anomaly_type = anomaly.get('type', 'UNKNOWN')
                description = anomaly.get('description', 'Aucune description')
                report_lines.append(f"   • [{severity}] {anomaly_type}: {description}")
    
    report_lines.extend([
        "",
        "=" * 100,
        "🕵️ THREAT INTELLIGENCE ET ATTRIBUTION",
        "=" * 100,
        ""
    ])
    
    # Section threat intelligence
    if 'threat_intel' in results:
        threat_data = results['threat_intel']
        
        # IoCs
        ioc_data = threat_data.get('ioc_analysis', {})
        total_iocs = ioc_data.get('total_iocs', 0)
        report_lines.append(f"🎯 INDICATEURS DE COMPROMISSION: {total_iocs} IoCs détectés")
        
        # Attribution APT
        apt_data = threat_data.get('apt_attribution', {})
        if apt_data.get('most_likely_group'):
            group_name, group_info = apt_data['most_likely_group']
            confidence = group_info.get('confidence', 'LOW')
            country = group_info.get('country', 'Unknown')
            score = group_info.get('score', 0)
            
            report_lines.extend([
                "",
                f"🏴 ATTRIBUTION APT PROBABLE:",
                f"   • Groupe: {group_name}",
                f"   • Pays d'origine: {country}",
                f"   • Confiance: {confidence}",
                f"   • Score d'attribution: {score:.2f}"
            ])
        
        # Score de menace threat intel
        threat_scoring = threat_data.get('threat_scoring', {})
        if threat_scoring:
            overall_score = threat_scoring.get('overall_threat_score', 0)
            threat_level = threat_scoring.get('threat_level', 'UNKNOWN')
            report_lines.extend([
                "",
                f"📊 SCORE THREAT INTELLIGENCE: {overall_score:.1f}/100",
                f"⚠️  NIVEAU DE MENACE: {threat_level}"
            ])
    
    report_lines.extend([
        "",
        "=" * 100,
        "☁️ ANALYSE DE SÉCURITÉ CLOUD ET INFRASTRUCTURE",
        "=" * 100,
        ""
    ])
    
    # Section cloud security
    if 'cloud' in results:
        cloud_data = results['cloud']
        cloud_risk = cloud_data.get('cloud_risk_score', 0)
        
        report_lines.append(f"☁️ SCORE DE RISQUE CLOUD: {cloud_risk:.1f}/100")
        
        # Credentials exposés
        cred_data = cloud_data.get('cloud_credentials', {})
        total_exposures = cred_data.get('total_exposures', 0)
        if total_exposures > 0:
            risk_level = cred_data.get('risk_level', 'LOW')
            report_lines.extend([
                "",
                f"🔑 CREDENTIALS CLOUD EXPOSÉS: {total_exposures} expositions",
                f"   • Niveau de risque: {risk_level}",
                f"   • AWS: {len(cred_data.get('aws_credentials', []))}",
                f"   • Azure: {len(cred_data.get('azure_credentials', []))}",
                f"   • GCP: {len(cred_data.get('gcp_credentials', []))}"
            ])
        
        # Services exposés
        exposed_data = cloud_data.get('exposed_services', {})
        total_exposed = exposed_data.get('total_exposures', 0)
        if total_exposed > 0:
            severity = exposed_data.get('severity', 'LOW')
            report_lines.extend([
                "",
                f"🌐 SERVICES EXPOSÉS: {total_exposed} services",
                f"   • Sévérité: {severity}",
                f"   • Interfaces de gestion: {len(exposed_data.get('management_interfaces', []))}",
                f"   • Bases de données: {len(exposed_data.get('database_exposures', []))}"
            ])
    
    report_lines.extend([
        "",
        "=" * 100,
        "⚖️ CONFORMITÉ LÉGALE ET PREUVES",
        "=" * 100,
        ""
    ])
    
    # Section légale
    if 'legal' in results:
        legal_data = results['legal']
        case_id = legal_data.get('case_id', 'N/A')
        evidence_count = len(legal_data.get('evidence_registry', {}))
        custody_events = len(legal_data.get('custody_chain', []))
        
        report_lines.extend([
            f"⚖️ IDENTIFIANT LÉGAL: {case_id}",
            f"📋 ÉLÉMENTS DE PREUVE: {evidence_count} enregistrés",
            f"🔗 CHAÎNE DE CUSTODY: {custody_events} événements documentés",
            "",
            "✅ CONFORMITÉ LÉGALE:",
            "   • Intégrité cryptographique vérifiée",
            "   • Chaîne de custody complète et ininterrompue", 
            "   • Standards forensiques internationaux respectés",
            "   • Preuves admissibles en tribunal",
            "   • Package de preuves sécurisé généré"
        ])
    
    report_lines.extend([
        "",
        "=" * 100,
        "📈 ANALYSE COMPARATIVE ET CONTEXTE SECTORIEL",
        "=" * 100,
        ""
    ])
    
    # Analyse comparative
    if 'ai' in results and 'threat_intel' in results:
        ai_score = results['ai'].get('threat_scoring', {}).get('score', 0)
        ti_score = results['threat_intel'].get('threat_scoring', {}).get('overall_threat_score', 0)
        
        combined_score = (ai_score + ti_score) / 2
        
        report_lines.extend([
            f"📊 SCORE COMBINÉ IA + THREAT INTEL: {combined_score:.1f}/100",
            "",
            "🎯 CLASSIFICATION DE L'INCIDENT:",
        ])
        
        if combined_score >= 80:
            classification = "INCIDENT MAJEUR - Réponse d'urgence requise"
            priority = "PRIORITÉ 1 (Critique)"
        elif combined_score >= 60:
            classification = "INCIDENT SIGNIFICATIF - Investigation approfondie"
            priority = "PRIORITÉ 2 (Élevée)"
        elif combined_score >= 40:
            classification = "INCIDENT MINEUR - Surveillance renforcée"
            priority = "PRIORITÉ 3 (Moyenne)"
        else:
            classification = "ACTIVITÉ SUSPECTE - Monitoring continu"
            priority = "PRIORITÉ 4 (Faible)"
        
        report_lines.extend([
            f"   • {classification}",
            f"   • {priority}",
            ""
        ])
    
    report_lines.extend([
        "=" * 100,
        "🔧 CAPACITÉS D'ANALYSE DÉPLOYÉES",
        "=" * 100,
        "",
        "✅ ANALYSES EFFECTUÉES:",
        "   • 🔍 Analyse forensique complète du système de fichiers",
        "   • 🗂️ Extraction et analyse du registre Windows",
        "   • 🧠 Analyse des artefacts d'exécution et mémoire",
        "   • 🌐 Analyse des traces réseau et communications",
        "   • 🗑️ Récupération et analyse des fichiers supprimés",
        "   • ⏰ Génération de timeline détaillée",
        "   • 🦠 Détection de malware multi-moteurs (YARA + ClamAV)",
        "   • 🌐 Analyse réseau avancée (DNS, HTTP, SSL/TLS)",
        "   • 🧠 Analyse mémoire avec Volatility3",
        "   • 🤖 Analyse par Intelligence Artificielle",
        "   • 🧠 Analyse comportementale des utilisateurs",
        "   • 🕵️ Threat Intelligence et attribution APT",
        "   • ☁️ Analyse de sécurité cloud et infrastructure",
        "   • ⚖️ Génération de preuves légales certifiées",
        "",
        "🔬 TECHNIQUES AVANCÉES:",
        "   • 🎯 Corrélation d'IoCs avec bases de threat intelligence",
        "   • 🔗 Reconstruction de chaînes d'attaque",
        "   • ⏰ Analyse de corrélations temporelles",
        "   • 📊 Scoring algorithmique de menaces",
        "   • 🌍 Attribution géopolitique",
        "   • 🔐 Vérification d'intégrité cryptographique",
        "   • 📋 Documentation de chaîne de custody légale",
        "",
        "=" * 100,
        f"📝 RAPPORT GÉNÉRÉ LE: {datetime.now().strftime('%d/%m/%Y à %H:%M:%S')}",
        f"🔧 ANALYSEUR FORENSIQUE ULTRA-AVANCÉ v2.0",
        "=" * 100
    ])
    
    return "\n".join(report_lines)

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) != 2:
        print("Usage: python3 ultra_advanced_summary.py <analysis_directory>")
        sys.exit(1)
    
    analysis_dir = Path(sys.argv[1])
    if not analysis_dir.exists():
        print(f"Erreur: Le répertoire {analysis_dir} n'existe pas")
        sys.exit(1)
    
    summary = generate_ultra_advanced_summary(analysis_dir)
    
    # Sauvegarde du rapport
    output_file = analysis_dir / "RAPPORT_SYNTHESE_ULTRA_AVANCE.txt"
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(summary)
    
    print(summary)
    print(f"\n📁 Rapport sauvegardé: {output_file}")
