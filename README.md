## Structure du Projet

```
forensic_toolkit/
├── forensic_analyzer.py          # Analyseur principal
├── analyzers/                    # Modules d'analyse spécialisés
│   ├── advanced_memory_analyzer.py
│   ├── advanced_malware_detector.py
│   ├── advanced_network_analyzer.py
│   ├── ai_forensic_analyzer.py
│   ├── behavioral_analyzer.py
│   ├── threat_intelligence_analyzer.py
│   ├── legal_evidence_analyzer.py
│   ├── cloud_security_analyzer.py
│   ├── entry_point_analyzer.py
│   └── efs_entry_point_analyzer.py
├── reports/                      # Générateurs de rapports
│   └── ultra_advanced_summary.py
└── utils/                        # Utilitaires
    ├── integrate_entry_point.py
    └── clean_reports.py
```

## Autres fichiers et dossiers

- `config.ini` : Fichier de configuration des paramètres d’analyse et des modules.
- `install_tools.sh` : Script d’installation des dépendances et outils nécessaires.
- `analyses/` : Dossier pour stocker les résultats ou exports d’analyses.
- `disk-image/` : Dossier contenant les images disque à analyser (ex : L01-ntfs1-gen2.E01).



## Utilisation

### Installation des dépendances

```bash
chmod +x install_tools.sh
./install_tools.sh
```

### Analyse Forensique Complète

```bash
python3 analyze.py <image_disque>
```

## Capacités d'Analyse

- **16 phases d'analyse** complètes
- **Intelligence Artificielle** avec scoring
- **Analyse comportementale** des utilisateurs
- **Threat Intelligence** avec attribution APT
- **Analyse de point d'entrée** spécialisée
- **Conformité légale** automatisée
- **Sécurité Cloud** multi-plateforme
