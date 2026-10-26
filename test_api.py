from miel.enrichment.providers import (
    check_ip_abuseipdb,
    check_ip_virustotal,
)


ip_address = "8.8.8.8"

print("ABUSEIPDB")
print(check_ip_abuseipdb(ip_address))

print("\nVIRUSTOTAL")
print(check_ip_virustotal(ip_address))