#!/usr/bin/env python3
"""
Analyseur de Sécurité Cloud et Infrastructure
=============================================

Module d'analyse spécialisé dans la sécurité des environnements cloud,
l'infrastructure réseau et les architectures distribuées.

Fonctionnalités:
- Analyse de configuration cloud (AWS, Azure, GCP)
- Audit de sécurité infrastructure
- Détection d'exposition de services
- Analyse de journaux cloud
- Évaluation de compliance cloud
"""

import os
import json
import re
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import ipaddress
import base64

class CloudSecurityAnalyzer:
    """Analyseur de sécurité pour environnements cloud et infrastructure."""
    
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.cloud_dir = self.output_dir / "cloud_security"
        self.cloud_dir.mkdir(parents=True, exist_ok=True)
        
        # Bases de données de sécurité cloud
        self.cloud_vulnerabilities = {
            "aws_misconfigurations": {
                "s3_public_buckets": {
                    "severity": "HIGH",
                    "description": "Buckets S3 publiquement accessibles",
                    "impact": "Exposition de données sensibles"
                },
                "ec2_open_security_groups": {
                    "severity": "MEDIUM", 
                    "description": "Groupes de sécurité EC2 trop permissifs",
                    "impact": "Surface d'attaque élargie"
                },
                "iam_overprivileged": {
                    "severity": "HIGH",
                    "description": "Politiques IAM avec privilèges excessifs",
                    "impact": "Escalade de privilèges potentielle"
                }
            },
            "azure_misconfigurations": {
                "storage_public_access": {
                    "severity": "HIGH",
                    "description": "Comptes de stockage Azure publics",
                    "impact": "Fuite de données"
                },
                "vm_unencrypted_disks": {
                    "severity": "MEDIUM",
                    "description": "Disques de VM non chiffrés",
                    "impact": "Données non protégées au repos"
                }
            },
            "gcp_misconfigurations": {
                "gcs_public_buckets": {
                    "severity": "HIGH",
                    "description": "Buckets Google Cloud Storage publics",
                    "impact": "Exposition de données"
                },
                "compute_firewall_open": {
                    "severity": "MEDIUM",
                    "description": "Règles de pare-feu GCP permissives",
                    "impact": "Accès non autorisé"
                }
            }
        }
        
        # Patterns de détection cloud
        self.cloud_patterns = {
            "aws_keys": {
                "access_key": r"AKIA[0-9A-Z]{16}",
                "secret_key": r"[0-9a-zA-Z/+]{40}",
                "session_token": r"[A-Za-z0-9/+=]{100,}"
            },
            "azure_keys": {
                "subscription_id": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                "client_secret": r"[0-9a-zA-Z~._-]{34,44}"
            },
            "gcp_keys": {
                "service_account": r'"type": "service_account"',
                "private_key": r'"private_key": "-----BEGIN PRIVATE KEY-----'
            }
        }
        
        # Standards de compliance cloud
        self.compliance_frameworks = {
            "CIS_Controls": {
                "name": "Center for Internet Security Controls",
                "cloud_specific": True,
                "controls": ["Access Control", "Data Protection", "Logging"]
            },
            "NIST_Cybersecurity": {
                "name": "NIST Cybersecurity Framework",
                "cloud_specific": True,
                "controls": ["Identify", "Protect", "Detect", "Respond", "Recover"]
            },
            "ISO_27017": {
                "name": "ISO/IEC 27017 Cloud Security",
                "cloud_specific": True,
                "controls": ["Cloud-specific security controls"]
            },
            "SOC2": {
                "name": "Service Organization Control 2",
                "cloud_specific": True,
                "controls": ["Security", "Availability", "Processing Integrity"]
            }
        }
    
    def analyze_cloud_infrastructure(self, filesystem_data: Dict, network_data: Dict) -> Dict:
        """Analyse complète de l'infrastructure cloud."""
        print("☁️ Analyse de sécurité cloud et infrastructure...")
        
        results = {
            "cloud_credentials": self._detect_cloud_credentials(filesystem_data),
            "cloud_configurations": self._analyze_cloud_configs(filesystem_data),
            "exposed_services": self._detect_exposed_services(network_data),
            "infrastructure_vulnerabilities": self._assess_infrastructure_vulns(filesystem_data, network_data),
            "compliance_assessment": self._assess_cloud_compliance(filesystem_data),
            "cloud_risk_score": 0,
            "analysis_timestamp": datetime.now().isoformat()
        }
        
        # Calcul du score de risque cloud
        results["cloud_risk_score"] = self._calculate_cloud_risk_score(results)
        
        # Sauvegarde
        output_file = self.cloud_dir / "cloud_security_analysis.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        return results
    
    def _detect_cloud_credentials(self, filesystem_data: Dict) -> Dict:
        """Détecte les credentials cloud exposés."""
        credentials_found = {
            "aws_credentials": [],
            "azure_credentials": [],
            "gcp_credentials": [],
            "total_exposures": 0,
            "risk_level": "LOW"
        }
        
        # Recherche dans les fichiers récupérés
        if 'recovered_files' in filesystem_data:
            for file_info in filesystem_data['recovered_files']:
                file_content = file_info.get('content', '')
                file_path = file_info.get('path', '')
                
                # Détection AWS
                aws_access_key = re.search(self.cloud_patterns['aws_keys']['access_key'], file_content)
                if aws_access_key:
                    credentials_found["aws_credentials"].append({
                        "type": "AWS_ACCESS_KEY",
                        "file": file_path,
                        "key_fragment": aws_access_key.group()[:10] + "...",
                        "risk": "HIGH",
                        "exposure_type": "HARDCODED_CREDENTIAL"
                    })
                
                # Détection Azure
                azure_sub = re.search(self.cloud_patterns['azure_keys']['subscription_id'], file_content)
                if azure_sub:
                    credentials_found["azure_credentials"].append({
                        "type": "AZURE_SUBSCRIPTION_ID",
                        "file": file_path,
                        "id_fragment": azure_sub.group()[:8] + "...",
                        "risk": "MEDIUM",
                        "exposure_type": "CONFIGURATION_FILE"
                    })
                
                # Détection GCP
                if self.cloud_patterns['gcp_keys']['service_account'] in file_content:
                    credentials_found["gcp_credentials"].append({
                        "type": "GCP_SERVICE_ACCOUNT",
                        "file": file_path,
                        "risk": "HIGH",
                        "exposure_type": "SERVICE_ACCOUNT_KEY"
                    })
        
        # Calcul du total et niveau de risque
        total_exposures = (len(credentials_found["aws_credentials"]) +
                          len(credentials_found["azure_credentials"]) +
                          len(credentials_found["gcp_credentials"]))
        
        credentials_found["total_exposures"] = total_exposures
        
        if total_exposures > 5:
            credentials_found["risk_level"] = "CRITICAL"
        elif total_exposures > 2:
            credentials_found["risk_level"] = "HIGH"
        elif total_exposures > 0:
            credentials_found["risk_level"] = "MEDIUM"
        
        return credentials_found
    
    def _analyze_cloud_configs(self, filesystem_data: Dict) -> Dict:
        """Analyse les configurations cloud."""
        config_analysis = {
            "aws_configs": [],
            "azure_configs": [],
            "gcp_configs": [],
            "kubernetes_configs": [],
            "terraform_configs": [],
            "misconfigurations": [],
            "compliance_issues": []
        }
        
        if 'recovered_files' in filesystem_data:
            for file_info in filesystem_data['recovered_files']:
                file_path = file_info.get('path', '')
                file_content = file_info.get('content', '')
                
                # Analyse des fichiers de configuration AWS
                if any(aws_indicator in file_path.lower() 
                      for aws_indicator in ['.aws', 'credentials', 'config', 'cloudformation']):
                    aws_config = self._analyze_aws_config(file_content, file_path)
                    if aws_config:
                        config_analysis["aws_configs"].append(aws_config)
                
                # Analyse des fichiers Azure
                if any(azure_indicator in file_path.lower()
                      for azure_indicator in ['azure', 'arm-template', '.azurecli']):
                    azure_config = self._analyze_azure_config(file_content, file_path)
                    if azure_config:
                        config_analysis["azure_configs"].append(azure_config)
                
                # Analyse Kubernetes
                if any(k8s_indicator in file_path.lower()
                      for k8s_indicator in ['kube', 'kubernetes', 'deployment.yaml', 'service.yaml']):
                    k8s_config = self._analyze_k8s_config(file_content, file_path)
                    if k8s_config:
                        config_analysis["kubernetes_configs"].append(k8s_config)
                
                # Analyse Terraform
                if file_path.endswith('.tf') or 'terraform' in file_path.lower():
                    tf_config = self._analyze_terraform_config(file_content, file_path)
                    if tf_config:
                        config_analysis["terraform_configs"].append(tf_config)
        
        # Détection des mauvaises configurations
        config_analysis["misconfigurations"] = self._detect_misconfigurations(config_analysis)
        
        return config_analysis
    
    def _detect_exposed_services(self, network_data: Dict) -> Dict:
        """Détecte les services exposés sur Internet."""
        exposed_services = {
            "public_services": [],
            "cloud_services": [],
            "database_exposures": [],
            "management_interfaces": [],
            "total_exposures": 0,
            "severity": "LOW"
        }
        
        if 'connections' in network_data:
            for connection in network_data['connections']:
                dst_ip = connection.get('dst_ip', '')
                dst_port = connection.get('dst_port', 0)
                protocol = connection.get('protocol', '')
                
                # Vérification si IP publique
                if self._is_public_ip(dst_ip):
                    service_info = {
                        "ip": dst_ip,
                        "port": dst_port,
                        "protocol": protocol,
                        "service_type": self._identify_service_type(dst_port),
                        "risk_level": self._assess_service_risk(dst_port)
                    }
                    
                    # Catégorisation du service
                    if dst_port in [22, 3389, 5900, 5901]:  # SSH, RDP, VNC
                        exposed_services["management_interfaces"].append(service_info)
                    elif dst_port in [3306, 5432, 1433, 27017]:  # MySQL, PostgreSQL, SQL Server, MongoDB
                        exposed_services["database_exposures"].append(service_info)
                    elif dst_port in [80, 443, 8080, 8443]:  # HTTP/HTTPS
                        exposed_services["public_services"].append(service_info)
                    else:
                        # Détection de services cloud spécifiques
                        if self._is_cloud_service(dst_ip, dst_port):
                            exposed_services["cloud_services"].append(service_info)
                        else:
                            exposed_services["public_services"].append(service_info)
        
        # Calcul du total et sévérité
        total_exposures = (len(exposed_services["public_services"]) +
                          len(exposed_services["cloud_services"]) +
                          len(exposed_services["database_exposures"]) +
                          len(exposed_services["management_interfaces"]))
        
        exposed_services["total_exposures"] = total_exposures
        
        # Évaluation de la sévérité
        if exposed_services["database_exposures"] or len(exposed_services["management_interfaces"]) > 2:
            exposed_services["severity"] = "CRITICAL"
        elif total_exposures > 10:
            exposed_services["severity"] = "HIGH"
        elif total_exposures > 5:
            exposed_services["severity"] = "MEDIUM"
        
        return exposed_services
    
    def _assess_infrastructure_vulns(self, filesystem_data: Dict, network_data: Dict) -> Dict:
        """Évalue les vulnérabilités d'infrastructure."""
        vulnerabilities = {
            "network_vulnerabilities": [],
            "system_vulnerabilities": [],
            "configuration_vulnerabilities": [],
            "encryption_issues": [],
            "access_control_issues": [],
            "total_vulnerabilities": 0,
            "critical_count": 0
        }
        
        # Analyse des vulnérabilités réseau
        if 'connections' in network_data:
            for connection in network_data['connections']:
                # Détection de protocoles non sécurisés
                if connection.get('protocol') in ['HTTP', 'FTP', 'TELNET', 'SNMP']:
                    vulnerabilities["network_vulnerabilities"].append({
                        "type": "INSECURE_PROTOCOL",
                        "protocol": connection.get('protocol'),
                        "destination": f"{connection.get('dst_ip')}:{connection.get('dst_port')}",
                        "severity": "MEDIUM",
                        "description": "Utilisation de protocole non sécurisé"
                    })
        
        # Analyse des problèmes de chiffrement
        if 'encryption_status' in filesystem_data:
            for file_info in filesystem_data.get('files', []):
                if not file_info.get('encrypted', False) and file_info.get('sensitive', False):
                    vulnerabilities["encryption_issues"].append({
                        "type": "UNENCRYPTED_SENSITIVE_DATA",
                        "file": file_info.get('path', ''),
                        "severity": "HIGH",
                        "description": "Données sensibles non chiffrées"
                    })
        
        # Analyse des problèmes de contrôle d'accès
        if 'user_accounts' in filesystem_data:
            for user in filesystem_data['user_accounts']:
                if user.get('admin_privileges', False) and not user.get('mfa_enabled', False):
                    vulnerabilities["access_control_issues"].append({
                        "type": "ADMIN_WITHOUT_MFA",
                        "user": user.get('username', ''),
                        "severity": "HIGH",
                        "description": "Compte administrateur sans authentification multi-facteurs"
                    })
        
        # Comptage des vulnérabilités
        all_vulns = (vulnerabilities["network_vulnerabilities"] +
                    vulnerabilities["system_vulnerabilities"] +
                    vulnerabilities["configuration_vulnerabilities"] +
                    vulnerabilities["encryption_issues"] +
                    vulnerabilities["access_control_issues"])
        
        vulnerabilities["total_vulnerabilities"] = len(all_vulns)
        vulnerabilities["critical_count"] = sum(1 for vuln in all_vulns 
                                              if vuln.get('severity') == 'CRITICAL')
        
        return vulnerabilities
    
    def _assess_cloud_compliance(self, filesystem_data: Dict) -> Dict:
        """Évalue la conformité aux standards cloud."""
        compliance_assessment = {
            "framework_compliance": {},
            "overall_score": 0,
            "compliance_gaps": [],
            "recommendations": []
        }
        
        # Évaluation pour chaque framework
        for framework_id, framework_data in self.compliance_frameworks.items():
            compliance_score = self._evaluate_framework_compliance(framework_id, filesystem_data)
            compliance_assessment["framework_compliance"][framework_id] = {
                "name": framework_data["name"],
                "score": compliance_score,
                "status": "COMPLIANT" if compliance_score >= 80 else "NON_COMPLIANT",
                "gaps": self._identify_compliance_gaps(framework_id, filesystem_data)
            }
        
        # Score global
        if compliance_assessment["framework_compliance"]:
            scores = [f["score"] for f in compliance_assessment["framework_compliance"].values()]
            compliance_assessment["overall_score"] = sum(scores) / len(scores)
        
        # Recommandations générales
        compliance_assessment["recommendations"] = [
            "🔐 Implémenter le chiffrement de bout en bout",
            "🔑 Activer l'authentification multi-facteurs",
            "📊 Mettre en place un monitoring de sécurité",
            "🛡️ Configurer des politiques de sauvegarde",
            "📋 Effectuer des audits de sécurité réguliers"
        ]
        
        return compliance_assessment
    
    def _calculate_cloud_risk_score(self, analysis_results: Dict) -> float:
        """Calcule un score de risque cloud global."""
        risk_factors = {
            "credential_exposures": 0,
            "misconfigurations": 0,
            "exposed_services": 0,
            "vulnerabilities": 0,
            "compliance_gaps": 0
        }
        
        # Score des expositions de credentials
        cred_exposures = analysis_results.get('cloud_credentials', {}).get('total_exposures', 0)
        risk_factors["credential_exposures"] = min(cred_exposures * 15, 40)  # Max 40 points
        
        # Score des mauvaises configurations
        misconfigs = len(analysis_results.get('cloud_configurations', {}).get('misconfigurations', []))
        risk_factors["misconfigurations"] = min(misconfigs * 10, 25)  # Max 25 points
        
        # Score des services exposés
        exposed = analysis_results.get('exposed_services', {}).get('total_exposures', 0)
        risk_factors["exposed_services"] = min(exposed * 5, 20)  # Max 20 points
        
        # Score des vulnérabilités
        vulns = analysis_results.get('infrastructure_vulnerabilities', {}).get('total_vulnerabilities', 0)
        risk_factors["vulnerabilities"] = min(vulns * 3, 10)  # Max 10 points
        
        # Score de conformité (inversé)
        compliance_score = analysis_results.get('compliance_assessment', {}).get('overall_score', 100)
        risk_factors["compliance_gaps"] = max(0, (100 - compliance_score) * 0.05)  # Max 5 points
        
        total_risk = sum(risk_factors.values())
        return min(total_risk, 100.0)  # Cap à 100
    
    def generate_cloud_security_report(self, results: Dict) -> str:
        """Génère un rapport de sécurité cloud."""
        report_lines = [
            "=" * 80,
            "☁️ RAPPORT DE SÉCURITÉ CLOUD ET INFRASTRUCTURE",
            "=" * 80,
            ""
        ]
        
        # Score de risque global
        risk_score = results.get('cloud_risk_score', 0)
        report_lines.extend([
            f"📊 SCORE DE RISQUE CLOUD: {risk_score:.1f}/100",
            f"🎯 NIVEAU DE RISQUE: {self._categorize_cloud_risk(risk_score)}",
            ""
        ])
        
        # Credentials exposés
        cred_data = results.get('cloud_credentials', {})
        if cred_data.get('total_exposures', 0) > 0:
            report_lines.extend([
                "🔑 CREDENTIALS CLOUD EXPOSÉS",
                "-" * 50,
                f"AWS: {len(cred_data.get('aws_credentials', []))} expositions",
                f"Azure: {len(cred_data.get('azure_credentials', []))} expositions",
                f"GCP: {len(cred_data.get('gcp_credentials', []))} expositions",
                f"Niveau de risque: {cred_data.get('risk_level', 'UNKNOWN')}",
                ""
            ])
        
        # Services exposés
        exposed_data = results.get('exposed_services', {})
        if exposed_data.get('total_exposures', 0) > 0:
            report_lines.extend([
                "🌐 SERVICES EXPOSÉS",
                "-" * 50,
                f"Services publics: {len(exposed_data.get('public_services', []))}",
                f"Interfaces de gestion: {len(exposed_data.get('management_interfaces', []))}",
                f"Bases de données: {len(exposed_data.get('database_exposures', []))}",
                f"Sévérité: {exposed_data.get('severity', 'UNKNOWN')}",
                ""
            ])
        
        # Conformité
        compliance_data = results.get('compliance_assessment', {})
        if compliance_data:
            report_lines.extend([
                "📋 CONFORMITÉ AUX STANDARDS",
                "-" * 50,
                f"Score global: {compliance_data.get('overall_score', 0):.1f}%"
            ])
            
            for framework_id, framework_info in compliance_data.get('framework_compliance', {}).items():
                status_icon = "✅" if framework_info.get('status') == 'COMPLIANT' else "❌"
                report_lines.append(f"{status_icon} {framework_info.get('name', framework_id)}: {framework_info.get('score', 0):.1f}%")
        
        return "\n".join(report_lines)
    
    # Méthodes utilitaires
    def _is_public_ip(self, ip_str: str) -> bool:
        """Vérifie si une IP est publique."""
        try:
            ip = ipaddress.ip_address(ip_str)
            return not ip.is_private and not ip.is_loopback and not ip.is_multicast
        except:
            return False
    
    def _identify_service_type(self, port: int) -> str:
        """Identifie le type de service basé sur le port."""
        service_map = {
            22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "RDP",
            3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
            27017: "MongoDB", 6379: "Redis", 5900: "VNC"
        }
        return service_map.get(port, f"Port {port}")
    
    def _assess_service_risk(self, port: int) -> str:
        """Évalue le risque d'un service exposé."""
        high_risk_ports = [22, 3389, 3306, 5432, 1433, 27017, 5900]
        medium_risk_ports = [80, 8080, 8000, 8443]
        
        if port in high_risk_ports:
            return "HIGH"
        elif port in medium_risk_ports:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _is_cloud_service(self, ip: str, port: int) -> bool:
        """Détermine si un service est un service cloud."""
        # Simulation basique - en réalité nécessiterait une base de données d'IPs cloud
        cloud_port_ranges = [9000, 9001, 9002, 8080, 8443]
        return port in cloud_port_ranges
    
    def _analyze_aws_config(self, content: str, file_path: str) -> Optional[Dict]:
        """Analyse une configuration AWS."""
        if not content:
            return None
        
        config_analysis = {
            "file": file_path,
            "type": "AWS_CONFIG",
            "issues": [],
            "severity": "LOW"
        }
        
        # Recherche de problèmes de sécurité
        if "PublicReadWrite" in content or "AllUsers" in content:
            config_analysis["issues"].append("Public access detected")
            config_analysis["severity"] = "HIGH"
        
        return config_analysis if config_analysis["issues"] else None
    
    def _analyze_azure_config(self, content: str, file_path: str) -> Optional[Dict]:
        """Analyse une configuration Azure."""
        if not content:
            return None
        
        config_analysis = {
            "file": file_path,
            "type": "AZURE_CONFIG", 
            "issues": [],
            "severity": "LOW"
        }
        
        # Détection de problèmes Azure
        if "allowBlobPublicAccess" in content and "true" in content:
            config_analysis["issues"].append("Public blob access enabled")
            config_analysis["severity"] = "HIGH"
        
        return config_analysis if config_analysis["issues"] else None
    
    def _analyze_k8s_config(self, content: str, file_path: str) -> Optional[Dict]:
        """Analyse une configuration Kubernetes."""
        if not content:
            return None
        
        config_analysis = {
            "file": file_path,
            "type": "KUBERNETES_CONFIG",
            "issues": [],
            "severity": "LOW"
        }
        
        # Détection de problèmes K8s
        if "privileged: true" in content:
            config_analysis["issues"].append("Privileged container detected")
            config_analysis["severity"] = "HIGH"
        
        if "runAsRoot" in content:
            config_analysis["issues"].append("Container running as root")
            config_analysis["severity"] = "MEDIUM"
        
        return config_analysis if config_analysis["issues"] else None
    
    def _analyze_terraform_config(self, content: str, file_path: str) -> Optional[Dict]:
        """Analyse une configuration Terraform."""
        if not content:
            return None
        
        config_analysis = {
            "file": file_path,
            "type": "TERRAFORM_CONFIG",
            "issues": [],
            "severity": "LOW"
        }
        
        # Détection de problèmes Terraform
        if "0.0.0.0/0" in content:
            config_analysis["issues"].append("Wide-open security group rule")
            config_analysis["severity"] = "HIGH"
        
        return config_analysis if config_analysis["issues"] else None
    
    def _detect_misconfigurations(self, config_analysis: Dict) -> List[Dict]:
        """Détecte les mauvaises configurations."""
        misconfigurations = []
        
        # Analyse de toutes les configurations
        all_configs = (config_analysis.get('aws_configs', []) +
                      config_analysis.get('azure_configs', []) +
                      config_analysis.get('gcp_configs', []) +
                      config_analysis.get('kubernetes_configs', []) +
                      config_analysis.get('terraform_configs', []))
        
        for config in all_configs:
            if config.get('severity') in ['HIGH', 'CRITICAL']:
                misconfigurations.append({
                    "type": "SECURITY_MISCONFIGURATION",
                    "file": config.get('file', ''),
                    "config_type": config.get('type', ''),
                    "issues": config.get('issues', []),
                    "severity": config.get('severity', 'UNKNOWN')
                })
        
        return misconfigurations
    
    def _evaluate_framework_compliance(self, framework_id: str, filesystem_data: Dict) -> float:
        """Évalue la conformité à un framework spécifique."""
        # Simulation basique d'évaluation de conformité
        base_score = 70.0  # Score de base
        
        # Ajustements basés sur les données
        if 'encryption_enabled' in filesystem_data:
            base_score += 10
        
        if 'audit_logs' in filesystem_data:
            base_score += 10
        
        if 'access_controls' in filesystem_data:
            base_score += 10
        
        return min(base_score, 100.0)
    
    def _identify_compliance_gaps(self, framework_id: str, filesystem_data: Dict) -> List[str]:
        """Identifie les lacunes de conformité."""
        gaps = []
        
        # Vérifications communes
        if 'encryption_enabled' not in filesystem_data:
            gaps.append("Chiffrement des données manquant")
        
        if 'audit_logs' not in filesystem_data:
            gaps.append("Journalisation d'audit insuffisante")
        
        if 'mfa_enabled' not in filesystem_data:
            gaps.append("Authentification multi-facteurs non configurée")
        
        return gaps
    
    def _categorize_cloud_risk(self, risk_score: float) -> str:
        """Catégorise le niveau de risque cloud."""
        if risk_score >= 80:
            return "CRITIQUE"
        elif risk_score >= 60:
            return "ÉLEVÉ"
        elif risk_score >= 40:
            return "MOYEN"
        elif risk_score >= 20:
            return "FAIBLE"
        else:
            return "MINIMAL"
