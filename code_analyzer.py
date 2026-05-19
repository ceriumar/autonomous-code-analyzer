#!/usr/bin/env python3
"""
Autonomous Code Quality & Security Analysis Agent
Multi-agent system for automated code review, security scanning, and optimization
"""

import os
import json
import time
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import hashlib

class CodeAnalysisAgent:
    """Base code analysis agent"""
    
    def __init__(self, agent_id: str, model: str = "claude"):
        self.agent_id = agent_id
        self.model = model
        self.created_at = datetime.now().isoformat()
        self.analysis_log = []
        
    def log_analysis(self, analysis_type: str, details: Dict = None):
        """Log analysis activity"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "type": analysis_type,
            "details": details or {}
        }
        self.analysis_log.append(entry)
        print(f"[{self.agent_id}] {analysis_type}")
        
    def get_status(self) -> Dict:
        """Get agent status"""
        return {
            "agent_id": self.agent_id,
            "model": self.model,
            "created_at": self.created_at,
            "analyses": len(self.analysis_log),
            "status": "active"
        }


class SecurityScannerAgent(CodeAnalysisAgent):
    """Scans code for security vulnerabilities"""
    
    def __init__(self):
        super().__init__("security-scanner", "claude-sonnet")
        self.files_scanned = 0
        self.vulnerabilities_found = 0
        
    def scan_code(self, filename: str, code: str) -> Dict:
        """Scan code for security issues"""
        self.log_analysis("scan_code", {"filename": filename})
        
        vulnerabilities = self._detect_vulnerabilities(code)
        
        scan_result = {
            "filename": filename,
            "scan_time": datetime.now().isoformat(),
            "code_lines": len(code.split('\n')),
            "vulnerabilities": vulnerabilities,
            "severity_distribution": self._calculate_severity(vulnerabilities),
            "risk_score": self._calculate_risk_score(vulnerabilities),
            "recommendations": self._generate_recommendations(vulnerabilities)
        }
        
        self.files_scanned += 1
        self.vulnerabilities_found += len(vulnerabilities)
        return scan_result
    
    def _detect_vulnerabilities(self, code: str) -> List[Dict]:
        """Detect security vulnerabilities"""
        vulns = []
        
        # SQL Injection patterns
        if re.search(r'(SELECT|INSERT|UPDATE|DELETE).*\+.*str\(', code, re.IGNORECASE):
            vulns.append({
                "type": "SQL_INJECTION",
                "severity": "HIGH",
                "line": self._find_line(code, "SELECT"),
                "description": "Potential SQL injection vulnerability"
            })
        
        # Hardcoded credentials
        if re.search(r'(password|api_key|secret)\s*=\s*["']', code, re.IGNORECASE):
            vulns.append({
                "type": "HARDCODED_CREDENTIALS",
                "severity": "CRITICAL",
                "line": self._find_line(code, "password"),
                "description": "Hardcoded credentials detected"
            })
        
        # Unsafe deserialization
        if re.search(r'(pickle|yaml|json)\.load\(', code):
            vulns.append({
                "type": "UNSAFE_DESERIALIZATION",
                "severity": "HIGH",
                "line": self._find_line(code, "load"),
                "description": "Unsafe deserialization detected"
            })
        
        # Command injection
        if re.search(r'(os\.system|subprocess\.call)\(.*\+', code):
            vulns.append({
                "type": "COMMAND_INJECTION",
                "severity": "HIGH",
                "line": self._find_line(code, "system"),
                "description": "Potential command injection"
            })
        
        # Missing input validation
        if re.search(r'def\s+\w+\([^)]*\):', code) and not re.search(r'(validate|check|assert)', code):
            vulns.append({
                "type": "MISSING_INPUT_VALIDATION",
                "severity": "MEDIUM",
                "line": 1,
                "description": "Missing input validation in functions"
            })
        
        return vulns
    
    def _find_line(self, code: str, pattern: str) -> int:
        """Find line number of pattern"""
        for i, line in enumerate(code.split('\n'), 1):
            if pattern.lower() in line.lower():
                return i
        return 1
    
    def _calculate_severity(self, vulns: List[Dict]) -> Dict:
        """Calculate severity distribution"""
        dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for vuln in vulns:
            severity = vuln.get("severity", "LOW")
            if severity in dist:
                dist[severity] += 1
        return dist
    
    def _calculate_risk_score(self, vulns: List[Dict]) -> float:
        """Calculate overall risk score (0-100)"""
        score = 0
        for vuln in vulns:
            severity = vuln.get("severity", "LOW")
            if severity == "CRITICAL":
                score += 25
            elif severity == "HIGH":
                score += 15
            elif severity == "MEDIUM":
                score += 5
            elif severity == "LOW":
                score += 1
        return min(score, 100)
    
    def _generate_recommendations(self, vulns: List[Dict]) -> List[str]:
        """Generate security recommendations"""
        recs = []
        if any(v["severity"] == "CRITICAL" for v in vulns):
            recs.append("URGENT: Fix critical vulnerabilities immediately")
        if any(v["type"] == "HARDCODED_CREDENTIALS" for v in vulns):
            recs.append("Use environment variables for credentials")
        if any(v["type"] == "SQL_INJECTION" for v in vulns):
            recs.append("Use parameterized queries")
        if any(v["type"] == "COMMAND_INJECTION" for v in vulns):
            recs.append("Avoid shell=True in subprocess calls")
        return recs


class QualityAnalyzerAgent(CodeAnalysisAgent):
    """Analyzes code quality metrics"""
    
    def __init__(self):
        super().__init__("quality-analyzer", "claude-sonnet")
        self.files_analyzed = 0
        self.issues_found = 0
        
    def analyze_quality(self, filename: str, code: str) -> Dict:
        """Analyze code quality"""
        self.log_analysis("analyze_quality", {"filename": filename})
        
        metrics = {
            "filename": filename,
            "analysis_time": datetime.now().isoformat(),
            "lines_of_code": len(code.split('\n')),
            "complexity_score": self._calculate_complexity(code),
            "maintainability_index": self._calculate_maintainability(code),
            "code_smells": self._detect_code_smells(code),
            "style_issues": self._check_style(code),
            "documentation_coverage": self._check_documentation(code),
            "quality_grade": self._calculate_grade(code)
        }
        
        self.files_analyzed += 1
        self.issues_found += len(metrics["code_smells"]) + len(metrics["style_issues"])
        return metrics
    
    def _calculate_complexity(self, code: str) -> float:
        """Calculate cyclomatic complexity"""
        complexity = 1
        complexity += code.count("if ")
        complexity += code.count("for ")
        complexity += code.count("while ")
        complexity += code.count("except ")
        return min(complexity, 50)
    
    def _calculate_maintainability(self, code: str) -> float:
        """Calculate maintainability index (0-100)"""
        lines = len(code.split('\n'))
        complexity = self._calculate_complexity(code)
        
        # Simple formula
        mi = 171 - 5.2 * (complexity ** 0.4) - 0.23 * complexity - 16.2 * (lines ** 0.5)
        return max(0, min(100, mi))
    
    def _detect_code_smells(self, code: str) -> List[str]:
        """Detect code smells"""
        smells = []
        
        if len(code.split('\n')) > 500:
            smells.append("Large file (>500 lines)")
        
        if code.count("TODO") > 0:
            smells.append(f"TODO comments ({code.count('TODO')})")
        
        if code.count("FIXME") > 0:
            smells.append(f"FIXME comments ({code.count('FIXME')})")
        
        if re.search(r'def\s+\w+\([^)]{100,}\)', code):
            smells.append("Long parameter lists")
        
        if code.count("pass") > 5:
            smells.append("Multiple pass statements")
        
        return smells
    
    def _check_style(self, code: str) -> List[str]:
        """Check code style issues"""
        issues = []
        
        if re.search(r'\t', code):
            issues.append("Uses tabs instead of spaces")
        
        if re.search(r'  $', code, re.MULTILINE):
            issues.append("Trailing whitespace")
        
        if re.search(r'[a-z]_[a-z].*=[^=]', code) and not re.search(r'def ', code):
            issues.append("Inconsistent naming conventions")
        
        return issues
    
    def _check_documentation(self, code: str) -> float:
        """Check documentation coverage (0-100)"""
        functions = len(re.findall(r'def\s+\w+', code))
        docstrings = len(re.findall(r'"""', code)) // 2
        
        if functions == 0:
            return 100
        
        coverage = (docstrings / functions) * 100
        return min(coverage, 100)
    
    def _calculate_grade(self, code: str) -> str:
        """Calculate overall quality grade"""
        mi = self._calculate_maintainability(code)
        
        if mi >= 85:
            return "A"
        elif mi >= 70:
            return "B"
        elif mi >= 55:
            return "C"
        elif mi >= 40:
            return "D"
        else:
            return "F"


class PerformanceOptimizerAgent(CodeAnalysisAgent):
    """Identifies performance optimization opportunities"""
    
    def __init__(self):
        super().__init__("performance-optimizer", "claude-sonnet")
        self.optimizations_found = 0
        
    def analyze_performance(self, filename: str, code: str) -> Dict:
        """Analyze performance issues"""
        self.log_analysis("analyze_performance", {"filename": filename})
        
        optimizations = self._find_optimizations(code)
        
        analysis = {
            "filename": filename,
            "analysis_time": datetime.now().isoformat(),
            "optimization_opportunities": optimizations,
            "estimated_improvement": self._estimate_improvement(optimizations),
            "priority_optimizations": self._prioritize(optimizations),
            "implementation_effort": self._estimate_effort(optimizations)
        }
        
        self.optimizations_found += len(optimizations)
        return analysis
    
    def _find_optimizations(self, code: str) -> List[Dict]:
        """Find optimization opportunities"""
        opts = []
        
        # Nested loops
        if code.count("for ") >= 2:
            opts.append({
                "type": "NESTED_LOOPS",
                "description": "Consider using list comprehensions or vectorization",
                "impact": "HIGH",
                "effort": "MEDIUM"
            })
        
        # String concatenation in loops
        if re.search(r'for.*:\s*.*\+.*str', code):
            opts.append({
                "type": "STRING_CONCATENATION",
                "description": "Use list join instead of concatenation in loops",
                "impact": "MEDIUM",
                "effort": "LOW"
            })
        
        # Repeated function calls
        if re.search(r'\w+\.\w+\(\).*\w+\.\w+\(\)', code):
            opts.append({
                "type": "REPEATED_CALLS",
                "description": "Cache function results",
                "impact": "MEDIUM",
                "effort": "LOW"
            })
        
        # Large data structures
        if re.search(r'\[.*for.*in.*\]', code):
            opts.append({
                "type": "LARGE_LISTS",
                "description": "Consider generators for large datasets",
                "impact": "HIGH",
                "effort": "MEDIUM"
            })
        
        return opts
    
    def _estimate_improvement(self, opts: List[Dict]) -> str:
        """Estimate performance improvement"""
        high_impact = sum(1 for o in opts if o["impact"] == "HIGH")
        
        if high_impact >= 2:
            return "30-50% improvement possible"
        elif high_impact == 1:
            return "15-30% improvement possible"
        else:
            return "5-15% improvement possible"
    
    def _prioritize(self, opts: List[Dict]) -> List[Dict]:
        """Prioritize optimizations"""
        return sorted(opts, key=lambda x: (x["impact"] == "HIGH", x["effort"] != "HIGH"), reverse=True)
    
    def _estimate_effort(self, opts: List[Dict]) -> Dict:
        """Estimate implementation effort"""
        efforts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        for opt in opts:
            efforts[opt["effort"]] += 1
        return efforts


class CodeAnalysisOrchestrator:
    """Orchestrates multiple code analysis agents"""
    
    def __init__(self):
        self.security_scanner = SecurityScannerAgent()
        self.quality_analyzer = QualityAnalyzerAgent()
        self.performance_optimizer = PerformanceOptimizerAgent()
        self.created_at = datetime.now().isoformat()
        self.analysis_sessions = []
        
    def analyze_code(self, filename: str, code: str) -> Dict:
        """Conduct comprehensive code analysis"""
        print(f"\n🔍 Analyzing: {filename}")
        
        session = {
            "session_id": hashlib.md5(f"{filename}{time.time()}".encode()).hexdigest()[:8],
            "filename": filename,
            "started_at": datetime.now().isoformat(),
            "results": {}
        }
        
        # Security scan
        print("🔒 Security scanning...")
        security = self.security_scanner.scan_code(filename, code)
        session["results"]["security"] = security
        
        # Quality analysis
        print("📊 Quality analysis...")
        quality = self.quality_analyzer.analyze_quality(filename, code)
        session["results"]["quality"] = quality
        
        # Performance analysis
        print("⚡ Performance analysis...")
        performance = self.performance_optimizer.analyze_performance(filename, code)
        session["results"]["performance"] = performance
        
        session["completed_at"] = datetime.now().isoformat()
        self.analysis_sessions.append(session)
        
        return session
    
    def get_status(self) -> Dict:
        """Get orchestrator status"""
        return {
            "created_at": self.created_at,
            "sessions_conducted": len(self.analysis_sessions),
            "agents": {
                "security_scanner": self.security_scanner.get_status(),
                "quality_analyzer": self.quality_analyzer.get_status(),
                "performance_optimizer": self.performance_optimizer.get_status()
            },
            "total_files_scanned": self.security_scanner.files_scanned,
            "total_vulnerabilities": self.security_scanner.vulnerabilities_found,
            "total_issues": self.quality_analyzer.issues_found,
            "total_optimizations": self.performance_optimizer.optimizations_found
        }


def main():
    """Main execution"""
    print("🚀 Autonomous Code Quality & Security Analysis Agent")
    print("=" * 60)
    
    # Initialize orchestrator
    orchestrator = CodeAnalysisOrchestrator()
    
    # Sample code for analysis
    sample_code = """
def process_user_data(user_id, query):
    import os
    password = "admin123"
    
    # TODO: Add error handling
    connection = os.system("mysql -u root -p" + password)
    
    result = []
    for row in query.split(";"):
        result = result + str(row)
    
    return result

def validate_input(a, b, c, d, e, f, g, h):
    pass
"""
    
    # Conduct analysis
    analysis_session = orchestrator.analyze_code("sample_code.py", sample_code)
    
    # Print results
    print("\n" + "=" * 60)
    print("📋 ANALYSIS RESULTS")
    print("=" * 60)
    print(json.dumps(analysis_session, indent=2))
    
    # Print orchestrator status
    print("\n" + "=" * 60)
    print("📈 ORCHESTRATOR STATUS")
    print("=" * 60)
    print(json.dumps(orchestrator.get_status(), indent=2))
    
    print("\n✅ Code analysis completed successfully!")
    return analysis_session


if __name__ == "__main__":
    main()
