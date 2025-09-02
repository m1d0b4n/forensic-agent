#!/usr/bin/env python3
"""
FORENSIC TOOLKIT - SCRIPT PRINCIPAL SIMPLIFIÉ
Interface utilisateur pour lancer l'analyse forensique
"""

import sys
import os
import subprocess
from pathlib import Path

def main():
    """
    Script principal simplifié
    """
    if len(sys.argv) != 2:
        print("USAGE:")
        print("  python3 analyze.py <image_disque>")
        print("")
        print("EXEMPLE:")
        print("  python3 analyze.py ./disk-image/L01-ntfs1-gen2.E01")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    if not os.path.exists(image_path):
        print(f"ERREUR: Fichier image non trouvé: {image_path}")
        sys.exit(1)
    
    print("=" * 80)
    print("FORENSIC TOOLKIT v2.0 - ANALYSE FORENSIQUE ULTRA-AVANCÉE")
    print("=" * 80)
    print(f"Image à analyser: {image_path}")
    print("")
    
    # Lancement de l'analyseur principal
    forensic_script = Path("forensic_toolkit/forensic_analyzer.py")
    
    if not forensic_script.exists():
        print("ERREUR: Module forensic_analyzer.py non trouvé dans forensic_toolkit/")
        sys.exit(1)
    
    try:
        # Exécution du script principal
        result = subprocess.run([
            sys.executable, 
            str(forensic_script), 
            image_path
        ], check=True)
        
        print("\nAnalyse terminée avec succès!")
        
    except subprocess.CalledProcessError as e:
        print(f"ERREUR lors de l'analyse (code {e.returncode})")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nAnalyse interrompue par l'utilisateur")
        sys.exit(1)
    except Exception as e:
        print(f"ERREUR inattendue: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
