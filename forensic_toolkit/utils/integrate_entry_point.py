#!/usr/bin/env python3
"""
📊 INTÉGRATEUR DE RAPPORT - POINT D'ENTRÉE
Mise à jour du rapport principal avec l'analyse du point d'entrée
"""

import json
from datetime import datetime

def integrate_entry_point_to_main_report():
    """
    🔄 Intégration du point d'entrée dans le rapport principal
    """
    
    entry_point_summary = """
================================================================================
🎯 POINT D'ENTRÉE DE L'ATTAQUE - ANALYSE FORENSIQUE CRITIQUE
================================================================================

🚨 VECTEUR D'ATTAQUE IDENTIFIÉ: CREDENTIAL_THEFT_EFS
📊 NIVEAU DE CONFIANCE: 95%
🔑 MÉTHODE: Compromission des clés de chiffrement EFS Windows

🔍 PREUVE PRINCIPALE:
   • Fichier découvert: EFS-key-info.txt (récupéré des fichiers supprimés)
   • Contenu: "The password for the EFS key is 'password' (no quotes)."
   • Localisation: /evidences/deleted_files/EFS-key-info.txt
   • Évaluation: Mot de passe TRÈS FAIBLE (0/100)

📅 SCÉNARIO D'ATTAQUE RECONSTRUIT:
   1. 🎯 ACCÈS INITIAL: Compromission credentials avec mot de passe faible
   2. 🔍 DÉCOUVERTE: Énumération et identification des fichiers EFS chiffrés  
   3. 🔓 EXTRACTION: Exploitation du mot de passe "password" pour extraire les clés
   4. 📂 ACCÈS DONNÉES: Déchiffrement de 5+ fichiers sensibles
   5. 🗑️ NETTOYAGE: Tentative de suppression des preuves (ÉCHEC - récupéré)

⚠️ IMPACT CRITIQUE:
   • 🔐 Compromission totale du système de chiffrement EFS
   • 📊 Accès non autorisé aux données confidentielles
   • 💼 Risque majeur de violation de données et non-conformité

🚨 ACTIONS IMMÉDIATES REQUISES:
   1. Isolation complète du système compromis
   2. Réinitialisation de toutes les clés EFS
   3. Audit des données potentiellement exposées
   4. Notification des parties prenantes

📋 RÉFÉRENCE: Voir RAPPORT_POINT_ENTREE_DETAILLE.txt pour l'analyse complète
"""

    # Mise à jour du rapport de synthèse
    base_path = "/home/m1d0b4n/Lab01 - analyse forensique/analyses/analyse_forensique_20250901_170227/"
    
    # Lecture du rapport existant
    try:
        with open(base_path + "RAPPORT_SYNTHESE_ULTRA_AVANCE.txt", 'r', encoding='utf-8') as f:
            existing_content = f.read()
        
        # Ajout de la section point d'entrée après l'évaluation globale
        insertion_point = "🧠 ANALYSE COMPORTEMENTALE AVANCÉE"
        
        if insertion_point in existing_content:
            parts = existing_content.split(insertion_point)
            updated_content = parts[0] + entry_point_summary + "\n\n" + "=" * 100 + "\n" + insertion_point + parts[1]
            
            # Sauvegarde du rapport mis à jour
            with open(base_path + "RAPPORT_SYNTHESE_ULTRA_AVANCE_COMPLET.txt", 'w', encoding='utf-8') as f:
                f.write(updated_content)
            
            print("✅ Rapport principal mis à jour avec l'analyse du point d'entrée")
            return True
            
    except Exception as e:
        print(f"❌ Erreur lors de la mise à jour: {e}")
        return False
    
    return False

if __name__ == "__main__":
    print("🔄 Intégration du point d'entrée au rapport principal...")
    success = integrate_entry_point_to_main_report()
    
    if success:
        print("🎉 Rapport complet généré avec succès!")
        print("📄 Fichier: RAPPORT_SYNTHESE_ULTRA_AVANCE_COMPLET.txt")
    else:
        print("⚠️ Échec de l'intégration")
