#!/bin/bash

# Script d'installation des outils forensiques
# Compatible avec Kali Linux et ParrotOS

echo "🔧 Installation des outils forensiques requis..."
echo "=============================================="

# Mise à jour des paquets
echo "📦 Mise à jour des paquets..."
sudo apt update

# Installation des outils principaux
echo "🔨 Installation de SleuthKit..."
sudo apt install -y sleuthkit

echo "⏰ Installation de log2timeline/plaso (optionnel)..."
sudo apt install -y plaso-tools || echo "⚠️  plaso-tools non disponible, utilisation de l'alternative TSK"

echo "🔍 Installation d'Autopsy..."
sudo apt install -y autopsy

echo "💿 Installation des outils EWF (Expert Witness Format)..."
sudo apt install -y ewf-tools

echo "🐍 Installation des dépendances Python..."
sudo apt install -y python3-pip python3-dev python3-reportlab

echo ""
echo "✅ Installation terminée!"
echo ""
echo "Outils installés:"
echo "- SleuthKit (tsk_recover, fls, fsstat, mmls, etc.)"
echo "- log2timeline/plaso (si disponible, sinon alternative TSK)"
echo "- Autopsy (forensic browser)"
echo "- EWF Tools (pour les images .E01)"
echo "- ReportLab (génération de rapports PDF)"
echo ""
echo "🚀 Vous pouvez maintenant utiliser forensic_analyzer.py"
