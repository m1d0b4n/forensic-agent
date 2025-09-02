#!/usr/bin/env python3
"""
🎯 ANALYSEUR DE POINT D'ENTRÉE AVANCÉ - VERSION AMÉLIORÉE
Analyse spécialisée pour détecter le vecteur d'attaque initial basé sur les artefacts EFS
"""

import json
import os
from datetime import datetime
from pathlib import Path
import re

def analyze_efs_attack_vector(evidence_dir: str) -> dict:
    """
    🔍 Analyse spécialisée du vecteur d'attaque EFS découvert
    """
    print("🔍 [EFS ANALYZER] Analyse du vecteur d'attaque EFS...")
    
    analysis = {
        'attack_vector': 'EFS_CREDENTIAL_THEFT',
        'confidence_score': 0.0,
        'entry_point': None,
        'attack_details': {},
        'timeline': [],
        'risk_assessment': {},
        'evidence_found': [],
        'recommendations': []
    }
    
    evidence_path = Path(evidence_dir)
    
    # 1. Recherche du fichier EFS key info
    efs_key_file = evidence_path / "evidences" / "deleted_files" / "EFS-key-info.txt"
    
    if efs_key_file.exists():
        print("🔑 [EFS ANALYZER] Fichier de clé EFS détecté!")
        
        try:
            with open(efs_key_file, 'r') as f:
                content = f.read().strip()
            
            analysis['evidence_found'].append({
                'type': 'EFS_KEY_FILE',
                'file': str(efs_key_file),
                'content': content,
                'risk_level': 'CRITICAL'
            })
            
            # Extraction du mot de passe
            password_match = re.search(r'password.*?"([^"]+)"', content, re.IGNORECASE)
            if password_match:
                password = password_match.group(1)
                analysis['attack_details']['compromised_password'] = password
                analysis['confidence_score'] = 95.0
                
                # Évaluation de la faiblesse du mot de passe
                password_strength = analyze_password_strength(password)
                analysis['attack_details']['password_strength'] = password_strength
                
                print(f"🚨 [EFS ANALYZER] Mot de passe compromis détecté: '{password}'")
                print(f"📊 [EFS ANALYZER] Force du mot de passe: {password_strength['level']}")
        
        except Exception as e:
            print(f"❌ [EFS ANALYZER] Erreur lecture fichier EFS: {e}")
    
    # 2. Analyse des fichiers chiffrés récupérés
    encrypted_dir = evidence_path / "evidences" / "deleted_files" / "Encrypted"
    if encrypted_dir.exists():
        encrypted_files = list(encrypted_dir.rglob("*"))
        if encrypted_files:
            print(f"🔒 [EFS ANALYZER] {len(encrypted_files)} fichiers chiffrés trouvés")
            analysis['evidence_found'].append({
                'type': 'ENCRYPTED_FILES',
                'count': len(encrypted_files),
                'files': [str(f) for f in encrypted_files[:5]],  # Premier 5
                'risk_level': 'HIGH'
            })
            analysis['confidence_score'] += 20.0
    
    # 3. Détermination du point d'entrée
    if analysis['confidence_score'] > 80:
        analysis['entry_point'] = 'EFS_CREDENTIAL_COMPROMISE'
        analysis['attack_vector'] = 'CREDENTIAL_THEFT_EFS'
        
        # Reconstruction du scénario d'attaque
        analysis['attack_details']['attack_scenario'] = {
            'phase_1': 'Accès initial via credentials faibles ou volés',
            'phase_2': 'Découverte du système de chiffrement EFS',
            'phase_3': 'Extraction des clés de chiffrement EFS',
            'phase_4': 'Accès aux données chiffrées sensibles',
            'phase_5': 'Exfiltration potentielle des données'
        }
        
        # Timeline probable
        analysis['timeline'] = [
            {
                'phase': 'INITIAL_ACCESS',
                'method': 'Credential Compromise',
                'target': 'User Account with EFS Access',
                'risk': 'CRITICAL'
            },
            {
                'phase': 'PRIVILEGE_ESCALATION', 
                'method': 'EFS Key Extraction',
                'target': 'Encrypted File System',
                'risk': 'CRITICAL'
            },
            {
                'phase': 'DATA_ACCESS',
                'method': 'File Decryption',
                'target': 'Sensitive Encrypted Data',
                'risk': 'CRITICAL'
            }
        ]
    
    # 4. Évaluation des risques
    analysis['risk_assessment'] = {
        'data_exposure_risk': 90 if analysis['confidence_score'] > 80 else 50,
        'credential_compromise_risk': 95 if 'password' in str(analysis.get('attack_details', {})) else 30,
        'system_integrity_risk': 75,
        'business_impact_risk': 85,
        'overall_risk_score': int(analysis['confidence_score'])
    }
    
    # 5. Recommandations spécialisées
    analysis['recommendations'] = generate_efs_recommendations(analysis)
    
    return analysis

def analyze_password_strength(password: str) -> dict:
    """
    🔒 Analyse de la force du mot de passe
    """
    strength = {
        'password': password,
        'length': len(password),
        'level': 'UNKNOWN',
        'score': 0,
        'weaknesses': []
    }
    
    score = 0
    
    # Longueur
    if len(password) >= 12:
        score += 25
    elif len(password) >= 8:
        score += 15
    else:
        strength['weaknesses'].append('Trop court (< 8 caractères)')
    
    # Complexité
    if re.search(r'[a-z]', password):
        score += 10
    else:
        strength['weaknesses'].append('Pas de minuscules')
        
    if re.search(r'[A-Z]', password):
        score += 10
    else:
        strength['weaknesses'].append('Pas de majuscules')
        
    if re.search(r'[0-9]', password):
        score += 10
    else:
        strength['weaknesses'].append('Pas de chiffres')
        
    if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        score += 15
    else:
        strength['weaknesses'].append('Pas de caractères spéciaux')
    
    # Mots de passe communs
    common_passwords = ['password', '123456', 'admin', 'root', 'user']
    if password.lower() in common_passwords:
        score = 0
        strength['weaknesses'].append('Mot de passe très commun')
    
    strength['score'] = score
    
    # Classification
    if score >= 60:
        strength['level'] = 'FORT'
    elif score >= 40:
        strength['level'] = 'MOYEN'
    elif score >= 20:
        strength['level'] = 'FAIBLE'
    else:
        strength['level'] = 'TRÈS FAIBLE'
    
    return strength

def generate_efs_recommendations(analysis: dict) -> list:
    """
    💡 Génération de recommandations spécialisées pour EFS
    """
    recommendations = []
    
    if analysis['confidence_score'] > 80:
        recommendations.extend([
            {
                'priority': 'CRITICAL',
                'category': 'IMMEDIATE_ACTION',
                'title': '🚨 Isolation immédiate du système compromis',
                'description': 'Déconnecter immédiatement le système du réseau pour éviter l\'exfiltration',
                'timeline': 'IMMEDIATE (0-1h)'
            },
            {
                'priority': 'CRITICAL',
                'category': 'CREDENTIAL_SECURITY',
                'title': '🔐 Réinitialisation de tous les mots de passe EFS',
                'description': 'Changer tous les mots de passe associés aux clés EFS compromise',
                'timeline': 'IMMEDIATE (0-2h)'
            },
            {
                'priority': 'HIGH',
                'category': 'DATA_PROTECTION',
                'title': '🔒 Audit de tous les fichiers EFS accessibles',
                'description': 'Identifier tous les fichiers potentiellement compromis via EFS',
                'timeline': 'URGENT (2-24h)'
            },
            {
                'priority': 'HIGH',
                'category': 'MONITORING',
                'title': '🔍 Surveillance des accès aux données sensibles',
                'description': 'Mettre en place une surveillance renforcée des accès aux données chiffrées',
                'timeline': 'URGENT (4-24h)'
            },
            {
                'priority': 'MEDIUM',
                'category': 'POLICY',
                'title': '📋 Révision de la politique de chiffrement',
                'description': 'Revoir les politiques EFS et implémenter des clés plus fortes',
                'timeline': 'SHORT_TERM (1-7 jours)'
            }
        ])
    
    # Recommandations générales de sécurité
    recommendations.extend([
        {
            'priority': 'HIGH',
            'category': 'PASSWORD_POLICY',
            'title': '🛡️ Renforcement de la politique de mots de passe',
            'description': 'Implémenter une politique de mots de passe complexes (12+ caractères)',
            'timeline': 'SHORT_TERM (1-7 jours)'
        },
        {
            'priority': 'MEDIUM',
            'category': 'ENCRYPTION',
            'title': '🔐 Migration vers BitLocker ou solutions plus robustes',
            'description': 'Évaluer la migration d\'EFS vers des solutions de chiffrement plus sécurisées',
            'timeline': 'MEDIUM_TERM (1-4 semaines)'
        },
        {
            'priority': 'MEDIUM',
            'category': 'MONITORING',
            'title': '📊 Déploiement de solutions EDR/XDR',
            'description': 'Implémenter une surveillance comportementale avancée',
            'timeline': 'MEDIUM_TERM (2-8 semaines)'
        }
    ])
    
    return recommendations

def main():
    """Point d'entrée principal"""
    import sys
    
    if len(sys.argv) != 2:
        print("Usage: python3 efs_entry_point_analyzer.py <evidence_directory>")
        sys.exit(1)
    
    evidence_dir = sys.argv[1]
    
    print("=" * 80)
    print("🎯 ANALYSEUR DE POINT D'ENTRÉE EFS - VERSION SPÉCIALISÉE")
    print("=" * 80)
    
    # Analyse
    results = analyze_efs_attack_vector(evidence_dir)
    
    # Sauvegarde
    output_file = os.path.join(evidence_dir, "efs_entry_point_analysis.json")
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print(f"✅ [EFS ANALYZER] Analyse sauvegardée: {output_file}")
    
    # Affichage du résumé
    print(f"\n🎯 VECTEUR D'ATTAQUE IDENTIFIÉ: {results['attack_vector']}")
    print(f"📊 NIVEAU DE CONFIANCE: {results['confidence_score']:.1f}%")
    print(f"🔑 POINT D'ENTRÉE: {results['entry_point']}")
    print(f"⚠️ RISQUE GLOBAL: {results['risk_assessment']['overall_risk_score']}/100")
    
    if 'compromised_password' in results['attack_details']:
        pwd = results['attack_details']['compromised_password']
        strength = results['attack_details']['password_strength']
        print(f"🚨 MOT DE PASSE COMPROMIS: '{pwd}' (Force: {strength['level']})")
    
    print(f"\n💡 RECOMMANDATIONS CRITIQUES:")
    critical_recs = [r for r in results['recommendations'] if r['priority'] == 'CRITICAL']
    for i, rec in enumerate(critical_recs, 1):
        print(f"   {i}. {rec['title']}")

if __name__ == "__main__":
    main()
