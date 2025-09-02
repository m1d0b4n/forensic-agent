#!/usr/bin/env python3
"""
Nettoyeur de rapports - Suppression des emojis pour format professionnel
"""

import re
import os
from pathlib import Path

def clean_emojis_from_text(text):
    """
    Supprime tous les emojis du texte et nettoie le formatage
    """
    # Pattern pour détecter les emojis Unicode
    emoji_pattern = re.compile(
        "[\U0001F1E0-\U0001F1FF"  # flags (iOS)
        "\U0001F300-\U0001F5FF"  # symbols & pictographs
        "\U0001F600-\U0001F64F"  # emoticons
        "\U0001F680-\U0001F6FF"  # transport & map
        "\U0001F700-\U0001F77F"  # alchemical symbols
        "\U0001F780-\U0001F7FF"  # Geometric Shapes Extended
        "\U0001F800-\U0001F8FF"  # Supplemental Arrows-C
        "\U0001F900-\U0001F9FF"  # Supplemental Symbols and Pictographs
        "\U0001FA00-\U0001FA6F"  # Chess Symbols
        "\U0001FA70-\U0001FAFF"  # Symbols and Pictographs Extended-A
        "\U00002702-\U000027B0"  # Dingbats
        "\U000024C2-\U0001F251"  # various symbols
        "]+", flags=re.UNICODE)
    
    # Suppression des emojis
    cleaned_text = emoji_pattern.sub('', text)
    
    # Nettoyage des espaces multiples
    cleaned_text = re.sub(r'\s+', ' ', cleaned_text)
    
    # Nettoyage des lignes vides multiples
    cleaned_text = re.sub(r'\n\s*\n\s*\n', '\n\n', cleaned_text)
    
    # Remplacement des marqueurs emoji par des équivalents texte
    replacements = {
        '🎯': '[CIBLE]',
        '🔍': '[ANALYSE]',
        '📊': '[DONNEES]',
        '🚨': '[ALERTE]',
        '⚠️': '[ATTENTION]',
        '✅': '[OK]',
        '❌': '[ERREUR]',
        '🔒': '[SECURITE]',
        '🔑': '[CLE]',
        '📅': '[DATE]',
        '📁': '[DOSSIER]',
        '📄': '[FICHIER]',
        '💾': '[SYSTEME]',
        '🌐': '[RESEAU]',
        '🛡️': '[PROTECTION]',
        '⏰': '[TEMPS]',
        '🔧': '[OUTILS]',
        '📋': '[RAPPORT]',
        '💡': '[RECOMMANDATION]',
        '🏆': '[RESULTAT]',
        '⚖️': '[LEGAL]',
        '🎉': '[SUCCES]',
        '🔥': '[CRITIQUE]'
    }
    
    for emoji, replacement in replacements.items():
        cleaned_text = cleaned_text.replace(emoji, replacement)
    
    return cleaned_text

def clean_report_file(file_path):
    """
    Nettoie un fichier de rapport en supprimant les emojis
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        cleaned_content = clean_emojis_from_text(content)
        
        # Sauvegarde du fichier nettoyé
        clean_path = str(file_path).replace('.txt', '_CLEAN.txt')
        with open(clean_path, 'w', encoding='utf-8') as f:
            f.write(cleaned_content)
        
        print(f"Fichier nettoyé: {clean_path}")
        return clean_path
        
    except Exception as e:
        print(f"Erreur lors du nettoyage de {file_path}: {e}")
        return None

def main():
    """
    Nettoie tous les rapports du répertoire d'analyse
    """
    base_dir = "/home/m1d0b4n/Lab01 - analyse forensique/analyses/analyse_forensique_20250901_170227/"
    
    # Fichiers à nettoyer
    files_to_clean = [
        "RAPPORT_SYNTHESE_ULTRA_AVANCE.txt",
        "RAPPORT_SYNTHESE_ULTRA_AVANCE_COMPLET.txt", 
        "RAPPORT_POINT_ENTREE_DETAILLE.txt"
    ]
    
    print("Nettoyage des rapports - Suppression des emojis...")
    print("=" * 60)
    
    cleaned_files = []
    
    for filename in files_to_clean:
        file_path = base_dir + filename
        if os.path.exists(file_path):
            clean_file = clean_report_file(file_path)
            if clean_file:
                cleaned_files.append(clean_file)
    
    print(f"\nNettoyage terminé. {len(cleaned_files)} fichiers traités.")
    print("\nFichiers nettoyés créés:")
    for clean_file in cleaned_files:
        print(f"  - {os.path.basename(clean_file)}")

if __name__ == "__main__":
    main()
