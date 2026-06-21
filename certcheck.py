#!/usr/bin/env python3
"""CertCheck — SSL certificate expiry checker & monitor. Author: HamdenTwins Digital. MIT. v1.0.0"""
import sys, socket, ssl, argparse, json
from datetime import datetime
V="1.0.0"

def check_cert(hostname, port=443, timeout=5):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ss:
                cert = ss.getpeercert()
                expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                issuer = dict(x[0] for x in cert["issuer"])
                subject = dict(x[0] for x in cert["subject"])
                days_left = (expiry - datetime.now()).days
                return {"host":hostname,"port":port,"subject":subject.get("commonName","?"),"issuer":issuer.get("organizationName","?"),"expires":cert["notAfter"],"days_left":days_left,"status":"EXPIRED" if days_left<0 else "CRITICAL" if days_left<7 else "WARNING" if days_left<30 else "OK"}
    except Exception as e: return {"host":hostname,"port":port,"error":str(e)[:80],"status":"ERROR"}

def main():
    p = argparse.ArgumentParser(description=f"CertCheck v{V}")
    p.add_argument("hosts",nargs="+",help="Hostnames to check")
    p.add_argument("--json",action="store_true")
    p.add_argument("--days",type=int,default=30,help="Warning threshold in days")
    a = p.parse_args()
    
    results = [check_cert(h) for h in a.hosts]
    
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"CertCheck v{V}\n")
        for r in results:
            icon = {"OK":"✅","WARNING":"⚠️","CRITICAL":"🔴","EXPIRED":"💀","ERROR":"❌"}.get(r["status"],"❓")
            if "error" in r: print(f"  {icon} {r['host']}: {r['error']}")
            else: print(f"  {icon} {r['host']}: {r['days_left']}d left — expires {r['expires']} — {r['issuer']}")
    sys.exit(1 if any(r.get("status") in ("EXPIRED","CRITICAL","ERROR") for r in results) else 0)

if __name__=="__main__": main()
