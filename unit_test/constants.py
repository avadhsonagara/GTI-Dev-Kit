DOMAIN = "example.com"

ENRICH_DOMAIN_RELATIONSHIP_API_RESPONSE = {
    "data": {
        "id": DOMAIN,
        "type": "domain",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}"
        },
        "attributes": {
            "popularity_ranks": {
                "Majestic": {"rank": 146, "timestamp": 1755009490},
                "Statvoo": {"timestamp": 1684169881, "rank": 12875},
                "Alexa": {"timestamp": 1684083481, "rank": 12875},
                "Cisco Umbrella": {"rank": 7288, "timestamp": 1755009481},
                "Cloudflare Radar": {"rank": 200, "timestamp": 1755009483}
            },
            "threat_severity": {
                "version": "D3",
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {
                    "has_bad_communicating_files_high": True,
                    "has_bad_communicating_files_medium": True,
                    "belongs_to_bad_collection": True,
                    "domain_rank": "8864"
                },
                "last_analysis_date": "1754077171",
                "level_description": "Severity NONE because it has no detections."
            },
            "reputation": 8,
            "tld": "com",
            "registrar": "RESERVED-Internet Assigned Numbers Authority",
            "last_dns_records": [
                {"type": "AAAA", "ttl": 211, "value": "2600:1408:ec00:36::1736:7f31"},
                {"type": "A", "ttl": 224, "value": "96.7.128.175"},
                {"type": "TXT", "ttl": 5846, "value": "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"},
                {"type": "TXT", "ttl": 5846, "value": "v=spf1 -all"},
                {"type": "A", "ttl": 224, "value": "23.192.228.84"},
                {"type": "AAAA", "ttl": 211, "value": "2600:1406:bc00:53::b81e:94c8"},
                {"type": "SOA", "ttl": 595, "value": "ns.icann.org", "rname": "noc.dns.icann.org", "serial": 2025011746, "refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 3600},
                {"type": "A", "ttl": 224, "value": "23.192.228.80"},
                {"type": "AAAA", "ttl": 211, "value": "2600:1406:3a00:21::173e:2e66"},
                {"type": "AAAA", "ttl": 211, "value": "2600:1406:3a00:21::173e:2e65"},
                {"type": "NS", "ttl": 4777, "value": "a.iana-servers.net"},
                {"type": "A", "ttl": 224, "value": "23.215.0.138"},
                {"type": "MX", "ttl": 16047, "priority": 0, "value": ""},
                {"type": "A", "ttl": 224, "value": "23.215.0.136"},
                {"type": "AAAA", "ttl": 211, "value": "2600:1406:bc00:53::b81e:94ce"},
                {"type": "A", "ttl": 224, "value": "96.7.128.198"},
                {"type": "AAAA", "ttl": 211, "value": "2600:1408:ec00:36::1736:7f24"},
                {"type": "NS", "ttl": 4777, "value": "b.iana-servers.net"}
            ],
            "first_seen_itw_date": 1530174464,
            "whois": "Creation Date: 1995-08-14T04:00:00Z\nDNSSEC: signedDelegation\nDomain Name: EXAMPLE.COM\nDomain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\nDomain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\nDomain Status: clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited\nName Server: A.IANA-SERVERS.NET\nName Server: B.IANA-SERVERS.NET\nRegistrar IANA ID: 376\nRegistrar URL: http://res-dom.iana.org\nRegistrar WHOIS Server: whois.iana.org\nRegistrar: RESERVED-Internet Assigned Numbers Authority\nRegistry Domain ID: 2336799_DOMAIN_COM-VRSN\nRegistry Expiry Date: 2025-08-13T04:00:00Z\nUpdated Date: 2024-08-14T07:01:34Z\ncreated: 1992-01-01\ndomain: EXAMPLE.COM\norganisation: Internet Assigned Numbers Authority\nsource: IANA",
            "last_update_date": 1723618894,
            "last_analysis_results": {
                "Acronis": {"method": "blacklist", "engine_name": "Acronis", "category": "harmless", "result": "clean"},
                "0xSI_f33d": {"method": "blacklist", "engine_name": "0xSI_f33d", "category": "undetected", "result": "unrated"}
                # ... (other analysis results omitted for brevity)
            },
            "mandiant_ic_score": 0,
            "last_seen_itw_date": 1753273339,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 29,
                "harmless": 65,
                "timeout": 0
            },
            "last_modification_date": 1755088735,
            "last_https_certificate": {
                "cert_signature": {
                    "signature_algorithm": "1.2.840.10045.4.3.3",
                    "signature": "3065023100f9a6824653db6fe558faee1abcfc9a1bb7ef50326a37c2b096b5c3e17a6d4fb40bf83d37f8103f154128ddd0f58b3dfb0230646378e1b2e2c05bba56b036ed5ff430c69ea436c2b88e1d7f463bd5ff6eb4b3143033f18ceedd3e4f4b8fd8bf98d765"
                },
                "extensions": {
                    "authority_key_identifier": {"keyid": "8a23eb9e6bd7f9375df96d2139769aa167de10a8"},
                    "subject_key_identifier": "f0c16a320decdac7ea8fcd0d6d191259d1be72ed",
                    "subject_alternative_name": ["*.example.com", "example.com"],
                    "certificate_policies": ["2.23.140.1.2.2"],
                    "key_usage": ["digitalSignature", "keyAgreement"],
                    "extended_key_usage": ["serverAuth", "clientAuth"],
                    "crl_distribution_points": [
                        "http://crl3.digicert.com/DigiCertGlobalG3TLSECCSHA3842020CA1-2.crl",
                        "http://crl4.digicert.com/DigiCertGlobalG3TLSECCSHA3842020CA1-2.crl"
                    ]
                }
            },
            "last_analysis_date": 1755081367,
            "last_dns_records_date": 1755081395,
            "last_https_certificate_date": 1755081395,
            "whois_date": 1754249959,
            "creation_date": 808372800,
            "gti_assessment": {
                "threat_score": {"value": 0},
                "contributing_factors": {
                    "mandiant_analyst_benign": True,
                    "malicious_sandbox_verdict": False,
                    "mandiant_confidence_score": 0,
                    "pervasive_indicator": True,
                    "google_mobile_malware_analysis": True,
                    "gti_confidence_score": 0,
                    "associated_malware_configuration": True,
                    "google_malware_analysis": True
                },
                "severity": {"value": "SEVERITY_NONE"},
                "verdict": {"value": "VERDICT_BENIGN"},
                "description": "This indicator was determined as benign by a Mandiant analyst and likely poses no threat."
            }
        },
        "relationships": {
            "related_threat_actors": {"data": [], "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/related_threat_actors?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/related_threat_actors"}},
            "software_toolkits": {"data": [], "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/software_toolkits?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/software_toolkits"}},
            "comments": {
                "data": [
                    {"type": "comment", "id": f"d-{DOMAIN}-53c4ee48"},
                    {"type": "comment", "id": f"d-{DOMAIN}-b3367d20"}
                    # ... (other comments omitted for brevity)
                ],
                "meta": {"cursor": "CmYKEQoEZGF0ZRIJCIeT08aa3P0CEk1qEXN-dmlydXN0b3RhbGNsb3VkcjgLEgZEb21haW4iC2V4YW1wbGUuY29tDAsSB0NvbW1lbnQiFGV4YW1wbGUuY29tLTE3ZTVlZWZiDBgAIAE="},
                "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/comments?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/comments", "next": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/comments?limit=20&cursor=CmYKEQoEZGF0ZRIJCIeT08aa3P0CEk1qEXN-dmlydXN0b3RhbGNsb3VkcjgLEgZEb21haW4iC2V4YW1wbGUuY29tDAsSB0NvbW1lbnQiFGV4YW1wbGUuY29tLTE3ZTVlZWZiDBgAIAE%3D"}
            },
            "reports": {
                "data": [
                    {"type": "collection", "id": "report--07c21ff12371d72802763a1ce5336f8d5ba0b7e3d8b26bb42fb6bce01737700e"},
                    {"type": "collection", "id": "report--0b2f7f0b7a284a075186a865e3665e6636cd0060d370d0ec8e6e9a6e01c7941c"}
                    # ... (other reports omitted for brevity)
                ],
                "meta": {"cursor": "eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"},
                "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/reports?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/reports", "next": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/reports?limit=20&cursor=eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"}
            },
            "campaigns": {"data": [], "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/campaigns?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/campaigns"}},
            "vulnerabilities": {"data": [], "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/vulnerabilities?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/vulnerabilities"}},
            "resolutions": {
                "data": [
                    {"type": "resolution", "id": f"23.192.228.80{DOMAIN}"},
                    {"type": "resolution", "id": f"23.192.228.84{DOMAIN}"}
                    # ... (other resolutions omitted for brevity)
                ],
                "meta": {"cursor": f"ClYKEQoEZGF0ZRIJCIDeq5zp6usCEj1qEXN-dmlydXN0b3RhbGNsb3VkcigLEgpSZXNvbHV0aW9uIhg5My4xODQuMjE2LjM0ZXhhbXBsZS5jb20MGAAgAQ=="},
                "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/resolutions?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/resolutions", "next": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/resolutions?limit=20&cursor=ClYKEQoEZGF0ZRIJCIDeq5zp6usCEj1qEXN-dmlydXN0b3RhbGNsb3VkcigLEgpSZXNvbHV0aW9uIhg5My4xODQuMjE2LjM0ZXhhbXBsZS5jb20MGAAgAQ%3D%3D"}
            },
            "malware_families": {
                "data": [
                    {"type": "collection", "id": "analysis_virustotal_zenbox_metasploit"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_quasarrat"}
                ],
                "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/malware_families?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/malware_families"}
            },
            "collections": {
                "data": [
                    {"type": "collection", "id": "01a0b648d01ba35039bc6227679b3bdc67f3300964056f1c289c8d78d4576f6d"},
                    {"type": "collection", "id": "03c85ae73aba9297a14cdd6a12f37ac20a68c709d84e1cb81e3f91804c63879f"}
                    # ... (other collections omitted for brevity)
                ],
                "meta": {"cursor": "eyJsaW1pdCI6IDIwLCAib2Zfc2V0IjogMjB9"},
                "links": {"self": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/collections?limit=20", "related": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/collections", "next": f"https://www.virustotal.com/api/v3/domains/{DOMAIN}/relationships/collections?limit=20&cursor=eyJsaW1pdCI6IDIwLCAib2Zfc2V0IjogMjB9"}
            }
        }
    }
}

ENRICH_DOMAIN_API_RESPONSE = {
    "data": {
        "id": DOMAIN,
        "type": "domain",
        "attributes": {
            "last_analysis_stats": {"malicious": 0, "harmless": 65, "undetected": 29, "suspicious": 0, "timeout": 0},
            "gti_assessment": {
                "verdict": {"value": "VERDICT_BENIGN"},
                "threat_score": {"value": 0},
                "severity": {"value": "SEVERITY_NONE"},
                "contributing_factors": {
                    "malicious_sandbox_verdict": False,
                    "mandiant_analyst_benign": True
                },
                "description": "This indicator was determined as benign."
            }
        }
    }
}

FILE_HASH = "0078c8132fb99b4bccbb2e2429885a857d6a89534f74e23e6a12821abd2c3db2"

ENRICH_FILE_API_RESPONSE = {
    "data": {
        "id": FILE_HASH,
        "type": "file",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/files/{FILE_HASH}"
        },
        "attributes": {
            "unique_sources": 1,
            "sha256": FILE_HASH,
            "times_submitted": 1,
            "last_modification_date": 1747713784,
            "authentihash": "51f0e2231c12ba010e1fedc0cf77fe02bc5f61e0ec66b52bdc410194f9eafdf2",
            "sha1": "33d915448f1bc6b8a479d160a73df38129a4ccb1",
            "available_tools": [
                "capa"
            ],
            "magic": "PE32+ executable (console) x86-64 (stripped to external PDB), for MS Windows",
            "last_analysis_date": 1747109144,
            "type_description": "Win32 EXE",
            "total_votes": {
                "harmless": 0,
                "malicious": 0
            },
            "md5": "37ece581c10a7a88ee6c666b13807a03",
            "type_tag": "peexe",
            "type_extension": "exe",
            "ssdeep": "49152:ieutLO9rb/TrvO90dL3BmAFd4A64nsfJJ2TIA5GNP1Jr4u/TgAPNdi9128qk1q4o:ieF+iIAEl1JPz212IhzL+Bzz3dw/Vkz",
            "size": 4385462,
            "sandbox_verdicts": {
                "C2AE": {
                    "category": "undetected",
                    "malware_classification": [
                        "UNKNOWN_VERDICT"
                    ],
                    "sandbox_name": "C2AE"
                }
            },
            "last_analysis_stats": {
                "malicious": 44,
                "suspicious": 0,
                "undetected": 29,
                "harmless": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 4
            },
            "first_submission_date": 1747109144,
            "reputation": 0,
            "vhash": "0460d6655d55557575157az28!z",
            "tlsh": "T156169D03FC9564A9C5E9F23089758392BA717858473127D33F64AABB2A737C41FB9390",
            "gti_assessment": {
                "threat_score": {
                    "value": 80
                },
                "verdict": {
                    "value": "VERDICT_MALICIOUS"
                },
                "severity": {
                    "value": "SEVERITY_HIGH"
                },
                "contributing_factors": {
                    "gavs_detections": 3,
                    "gavs_categories": [
                        "ransom"
                    ],
                    "normalised_categories": [
                        "ransomware"
                    ]
                },
                "description": "This indicator is malicious (high severity) with high impact. It was detected by Google's spam and threat filtering engines, categorised as ransomware and categorised as ransomware. Analysts should prioritize investigation."
            }
        }
    }
}

RELATIONSHIP_FILE_HASH = "001a2541de77dc468f7986948da56b03dad2f57c59b77142451bd4c9bef8f8d0"

ENRICH_FILE_RELATIONSHIPS_RESPONSE = {
    "data": {
        "id": RELATIONSHIP_FILE_HASH,
        "type": "file",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}"
        },
        "attributes": {
            "sha256": RELATIONSHIP_FILE_HASH,
            "type_tags": ["executable", "windows", "win32", "pe", "peexe"],
            "sha1": "33d915448f1bc6b8a479d160a73df38129a4ccb1",
            "type_extension": "exe",
            "reputation": 0,
            "md5": "37ece581c10a7a88ee6c666b13807a03",
            "tags": ["peexe", "64bits", "overlay", "spreader"],
            "last_analysis_date": 1747109144,
            "ssdeep": "49152:ieutLO9rb/TrvO90dL3BmAFd4A64nsfJJ2TIA5GNP1Jr4u/TgAPNdi9128qk1q4o:ieF+iIAEl1JPz212IhzL+Bzz3dw/Vkz",
            "type_description": "Win32 EXE",
            "sandbox_verdicts": {
                "C2AE": {
                    "category": "undetected",
                    "malware_classification": ["UNKNOWN_VERDICT"],
                    "sandbox_name": "C2AE"
                }
            },
            "total_votes": {"harmless": 0, "malicious": 0},
            "names": ["/scratch/zoo/2025/05/13/37ece581c10a7a88ee6c666b13807a03"],
            "tlsh": "T156169D03FC9564A9C5E9F23089758392BA717858473127D33F64AABB2A737C41FB9390",
            "vhash": "0460d6655d55557575157az28!z",
            "unique_sources": 1,
            "filecondis": {"dhash": "587c3e1c0e260b00", "raw_md5": "316cea3edc759c94fe20b6b2b88ce9dc"},
            "downloadable": True,
            "authentihash": "51f0e2231c12ba010e1fedc0cf77fe02bc5f61e0ec66b52bdc410194f9eafdf2",
            "last_modification_date": 1747713784,
            "last_analysis_stats": {
                "malicious": 44,
                "suspicious": 0,
                "undetected": 29,
                "harmless": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 4
            },
            "last_submission_date": 1747109144,
            "type_tag": "peexe",
            "times_submitted": 1,
            "available_tools": ["capa"],
            "magic": "PE32+ executable (console) x86-64 (stripped to external PDB), for MS Windows",
            "first_submission_date": 1747109144,
            "size": 4385462,
            "gti_assessment": {
                "contributing_factors": {
                    "gavs_detections": 3,
                    "normalised_categories": ["ransomware"],
                    "gavs_categories": ["ransom"]
                },
                "threat_score": {"value": 80},
                "verdict": {"value": "VERDICT_MALICIOUS"},
                "severity": {"value": "SEVERITY_HIGH"},
                "description": "This indicator is malicious (high severity) with high impact. It was detected by Google's spam and threat filtering engines, categorised as ransomware and categorised as ransomware. Analysts should prioritize investigation."
            }
        },
        "relationships": {
            "malware_families": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/malware_families?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/malware_families"
            }},
            "campaigns": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/campaigns?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/campaigns"
            }},
            "vulnerabilities": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/vulnerabilities?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/vulnerabilities"
            }},
            "collections": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/collections?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/collections"
            }},
            "reports": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/reports?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/reports"
            }},
            "comments": {"data": [
                {"type": "comment", "id": f"f-{RELATIONSHIP_FILE_HASH}-0834142e"},
                {"type": "comment", "id": f"f-{RELATIONSHIP_FILE_HASH}-85e09b06"},
                {"type": "comment", "id": f"f-{RELATIONSHIP_FILE_HASH}-9e9de98c"}
            ], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/comments?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/comments"
            }},
            "software_toolkits": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/software_toolkits?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/software_toolkits"
            }},
            "related_threat_actors": {"data": [], "links": {
                "self": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/relationships/related_threat_actors?limit=20",
                "related": f"https://www.virustotal.com/api/v3/files/{RELATIONSHIP_FILE_HASH}/related_threat_actors"
            }}
        }
    }
}

ENRICH_FILE_MITRE_RESPONSE = {
    "data": {
        "C2AE": {
            "tactics": [
                {
                    "name": "Persistence",
                    "id": "TA0003",
                    "techniques": [
                        {"name": "Registry Run Keys / Startup Folder", "id": "T1547.001"},
                        {"name": "Scheduled Task/Job", "id": "T1053"}
                    ]
                },
                {
                    "name": "Defense Evasion",
                    "id": "TA0005",
                    "techniques": [
                        {"name": "Obfuscated Files or Information", "id": "T1027"}
                    ]
                }
            ]
        }
    }
}

ENRICH_FILE_SANDBOX_RESPONSE = {
    "data": [
        {
            "attributes": {
                "sandbox_name": "C2AE",
                "id": "beh-001",
                "command_executions": [
                    "cmd.exe /c echo malicious > file.txt",
                    "net user add malicious_user"
                ]
            }
        },
        {
            "attributes": {
                "sandbox_name": "Zenbox",
                "id": "beh-002",
                "command_executions": [
                    "powershell.exe -exec bypass"
                ]
            }
        }
    ]
}

IP_ADDRESS = "8.8.8.8"
ENRICH_IP_RELATIONSHIP_API_RESPONSE = {
    "data": {
        "id": IP_ADDRESS,
        "type": "ip_address",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}"
        },
        "attributes": {
            "first_seen_itw_date": 1409607591,
            "as_owner": "GOOGLE",
            "reputation": 556,
            "last_analysis_date": 1755064038,
            "country": "US",
            "asn": 15169,
            "regional_internet_registry": "ARIN",
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 32,
                "harmless": 62,
                "timeout": 0
            },
            "whois_date": 1754827902,
            "network": "8.8.8.0/24",
            "last_seen_itw_date": 1755044120,
            "threat_severity": {
                "version": "I3",
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {
                    "has_bad_communicating_files_high": True,
                    "has_bad_communicating_files_medium": True,
                    "belongs_to_bad_collection": True
                },
                "last_analysis_date": "1755044938",
                "level_description": "Severity NONE because it has no detections."
            },
            "tags": [],
            "last_https_certificate_date": 1755064050,
            "mandiant_ic_score": 0,
            "whois": "NetRange: 8.8.8.0 - 8.8.8.255\nCIDR: 8.8.8.0/24\nNetName: GOGL\nNetHandle: NET-8-8-8-0-2\nParent: NET8 (NET-8-0-0-0-0)\nNetType: Direct Allocation\nOriginAS: \nOrganization: Google LLC (GOGL)\nRegDate: 2023-12-28\nUpdated: 2023-12-28\nRef: https://rdap.arin.net/registry/ip/8.8.8.0\nOrgName: Google LLC\nOrgId: GOGL\nAddress: 1600 Amphitheatre Parkway\nCity: Mountain View\nStateProv: CA\nPostalCode: 94043\nCountry: US\nRegDate: 2000-03-30\nUpdated: 2019-10-31\nComment: Please note that the recommended way to file abuse complaints are located in the following links. \nComment: \nComment: To report abuse and illegal activity: https://www.google.com/contact/\nComment: \nComment: For legal requests: http://support.google.com/legal \nComment: \nComment: Regards, \nComment: The Google Team\nRef: https://rdap.arin.net/registry/entity/GOGL\nOrgTechHandle: ZG39-ARIN\nOrgTechName: Google LLC\nOrgTechPhone: +1-650-253-0000 \nOrgTechEmail: arin-contact@google.com\nOrgTechRef: https://rdap.arin.net/registry/entity/ZG39-ARIN\nOrgAbuseHandle: ABUSE5250-ARIN\nOrgAbuseName: Abuse\nOrgAbusePhone: +1-650-253-0000 \nOrgAbuseEmail: network-abuse@google.com\nOrgAbuseRef: https://rdap.arin.net/registry/entity/ABUSE5250-ARIN\n",
            "total_votes": {
                "harmless": 236,
                "malicious": 44
            },
            "jarm": "29d3fd00029d29d00042d43d00041d598ac0c1012db967bb1ad0ff2491b3ae",
            "continent": "NA",
            "last_modification_date": 1755089627,
            "gti_assessment": {
                "contributing_factors": {
                    "normalised_categories": [
                        "phishing",
                        "malware",
                        "phishing",
                        "infostealer",
                        "malware",
                        "control-server"
                    ],
                    "mandiant_association_report": True,
                    "gti_confidence_score": 0,
                    "mandiant_confidence_score": 0,
                    "pervasive_indicator": True,
                    "mandiant_analyst_benign": True,
                    "malicious_sandbox_verdict": False,
                    "google_malware_analysis": True
                },
                "verdict": {"value": "VERDICT_BENIGN"},
                "severity": {"value": "SEVERITY_NONE"},
                "threat_score": {"value": 0},
                "description": "This indicator was determined as benign by a Mandiant analyst and likely poses no threat."
            }
        },
        "relationships": {
            "related_threat_actors": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/related_threat_actors?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/related_threat_actors"
                }
            },
            "reports": {
                "data": [
                    {"type": "collection", "id": "report--19-00000879"},
                    {"type": "collection", "id": "report--19-00007287"},
                    {"type": "collection", "id": "report--21-00005331"},
                    {"type": "collection", "id": "report--21-00006507"},
                    {"type": "collection", "id": "report--21-00006806", "context_attributes": {
                        "related_from": [{"type": "collection", "id": "report--21-00006507", "attributes": {
                            "name": "ICS Network Activity Report: March 15–21, 2021",
                            "tags": [],
                            "origin": "Google Threat Intelligence",
                            "collection_type": "report"
                        }}]
                    }},
                    {"type": "collection", "id": "report--21-00008593", "context_attributes": {
                        "related_from": [{"type": "collection", "id": "report--21-00008611", "attributes": {
                            "name": "ICS Network Activity Report: April 12–18, 2021",
                            "tags": [],
                            "origin": "Google Threat Intelligence",
                            "collection_type": "report"
                        }}]
                    }},
                    {"type": "collection", "id": "report--21-00008611"},
                    {"type": "collection", "id": "report--21-00009361"},
                    {"type": "collection", "id": "report--21-00009891"},
                    {"type": "collection", "id": "report--21-00011570"},
                    {"type": "collection", "id": "report--21-00013561"},
                    {"type": "collection", "id": "report--21-00014853"},
                    {"type": "collection", "id": "report--21-00015655"},
                    {"type": "collection", "id": "report--21-00018662"},
                    {"type": "collection", "id": "report--21-00021155"},
                    {"type": "collection", "id": "report--21-00025023"},
                    {"type": "collection", "id": "report--21-00025712"},
                    {"type": "collection", "id": "report--22-00004673"},
                    {"type": "collection", "id": "report--22-00005503", "context_attributes": {
                        "related_from": [{"type": "collection", "id": "report--22-00004673", "attributes": {
                            "name": "Czech Government Targeted with Russia-Ukraine Conflict Lure from Suspected Chinese Threat Group",
                            "tags": [],
                            "origin": "Google Threat Intelligence",
                            "collection_type": "report"
                        }}]
                    }},
                    {"type": "collection", "id": "report--22-00007926", "context_attributes": {
                        "related_from": [{"type": "collection", "id": "report--22-00004673", "attributes": {
                            "name": "Czech Government Targeted with Russia-Ukraine Conflict Lure from Suspected Chinese Threat Group",
                            "tags": [],
                            "origin": "Google Threat Intelligence",
                            "collection_type": "report"
                        }}]
                    }}
                ],
                "meta": {"cursor": "eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"},
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/reports?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/reports",
                    "next": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/reports?limit=20&cursor=eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"
                }
            },
            "vulnerabilities": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/vulnerabilities?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/vulnerabilities"
                }
            },
            "resolutions": {
                "data": [
                    {"type": "resolution", "id": f"{IP_ADDRESS}sanam.ie"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}dlufy.lat"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}dogukangazel.com.tr"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}198.qzz.io"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}gtm-cn-2g74cs7dp01.gtm-cw.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}xn--czrv40b45s.com"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}siproin.com.ar"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}risedigital.ma"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}netschool.ma"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}joystickstudios.ma"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}sthry.dpdns.org"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}faithex.ma"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}baidunewsblog.org.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}seonewsblog.org.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}sohunewsblog.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}taobaonewsblog.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}taobaonewsblog.org.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}cnnewsblog.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}sohunewsblog.org.cn"},
                    {"type": "resolution", "id": f"{IP_ADDRESS}cnnewsblog.org.cn"}
                ],
                "meta": {"cursor": f"ClYKEQoEZGF0ZRIJCLad2ryLh48DEj1qEXN-dmlydXN0b3RhbGNsb3VkcigLEgpSZXNvbHV0aW9uIhg4LjguOC44Y25uZXdzYmxvZy5vcmcuY24MGAAgAQ=="},
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/resolutions?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/resolutions",
                    "next": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/resolutions?limit=20&cursor=ClYKEQoEZGF0ZRIJCLad2ryLh48DEj1qEXN-dmlydXN0b3RhbGNsb3VkcigLEgpSZXNvbHV0aW9uIhg4LjguOC44Y25uZXdzYmxvZy5vcmcuY24MGAAgAQ%3D%3D"
                }
            },
            "comments": {
                "data": [
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-9a1efa42"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-eee06853"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-5b4ae5c2"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-a80560b3"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-ab69d19c"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-0772d4ca"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-3677dc43"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-285c4c87"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-a5526c3a"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-55e4225d"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-73104253"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-3be8e247"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-b32fade5"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-3f314021"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-c8ccf63b"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-a5d35211"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-5c8dd570"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-f045fee5"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-6093261d"},
                    {"type": "comment", "id": f"i-{IP_ADDRESS}-f423f04f"}
                ],
                "meta": {"cursor": f"CmEKEQoEZGF0ZRIJCJOX0P3s74sDEkhqEXN-dmlydXN0b3RhbGNsb3VkcjMLEglJcEFkZHJlc3MiBzguOC44LjgMCxIHQ29tbWVudCIQOC44LjguOC1mNDIzZjA0ZgwYACAB"},
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/comments?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/comments",
                    "next": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/comments?limit=20&cursor=CmEKEQoEZGF0ZRIJCJOX0P3s74sDEkhqEXN-dmlydXN0b3RhbGNsb3VkcjMLEglJcEFkZHJlc3MiBzguOC44LjgMCxIHQ29tbWVudCIQOC44LjguOC1mNDIzZjA0ZgwYACAB"
                }
            },
            "malware_families": {
                "data": [
                    {"type": "collection", "id": "analysis_virustotal_cape_dcrat"},
                    {"type": "collection", "id": "analysis_virustotal_cape_metasploit"},
                    {"type": "collection", "id": "analysis_virustotal_vmray_comments_asyncrat"},
                    {"type": "collection", "id": "analysis_virustotal_vmray_comments_quasarrat"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_asyncrat"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_cobaltstrike"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_metasploit"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_njrat"},
                    {"type": "collection", "id": "analysis_virustotal_zenbox_quasarrat"},
                    {"type": "collection", "id": "threatfox_elf_mirai"}
                ],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/malware_families?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/malware_families"
                }
            },
            "software_toolkits": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/software_toolkits?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/software_toolkits"
                }
            },
            "collections": {
                "data": [
                    {"type": "collection", "id": "05697f9748019f741e42b8633c240f5442458e57986a654125e93753cfd2e652"},
                    {"type": "collection", "id": "0a42f06eb1ab1612ebc1c6b7b2a85862c0469fdbd065798454a055a9f0c85ef4"},
                    {"type": "collection", "id": "0a7267fd188759ce84ecfc9008167a9cbd457fd14e4a0fccd39aef22e20a2c9c"},
                    {"type": "collection", "id": "0d757f885f9a5a94e382e8a6d0a2371659a5e425422c515b799cb4f86b99a356"},
                    {"type": "collection", "id": "100d2e703331aa1c3ae85898bc5f4623299cfc15b072c2686ae49a3c6cd0bf2c"},
                    {"type": "collection", "id": "11a4d1298538d915e6d7a3bd4c6f045a1ff0e1edc2396924cfd3d33d3cde3d63"},
                    {"type": "collection", "id": "12a423dc39d75e4cedd7aee52d4b7e628f170c9fcccf3c87f31892882df331fa"},
                    {"type": "collection", "id": "16817ea2e2130a9b979cd3123220155717c9c97603c6503cc1e1ca5ff907b018"},
                    {"type": "collection", "id": "1855d5c29b31d76e899745943710a929813a4e4293be7f28eec976ad29128ba5"},
                    {"type": "collection", "id": "1b815a0ecaf97e64988edf7ec602834dd3cb9eb66cbce0f7398538244e3eb601"},
                    {"type": "collection", "id": "1e46bfdfa2c3534a1355ffb9d7e75e01b5e3058f9b89b56deb06fc0ee661b215"},
                    {"type": "collection", "id": "1ed1e66d15fef841076cd493bc3dd3a9e04cc07b2d8fe82357b9fb812423002b"},
                    {"type": "collection", "id": "202c75f5451f2ec049798bc3c2a32fe81560bd1bee959533499cc2e20f47bf47"},
                    {"type": "collection", "id": "2441d3d0736ac4d8b411f5fd8fe7d7645ab688f7b55160b07ccce9baa631b00b"},
                    {"type": "collection", "id": "2b97f0bd6631b3f3d0bf2e9601307f23bd75b9b5103ac50c8b662bb287a6f65a"},
                    {"type": "collection", "id": "38ff14d6322f59feb863b2c88e53bc1e92cb6d815f94f6f6f9fd7e0efd16b88b"},
                    {"type": "collection", "id": "5189278986e304fc8e7a4b25bde7c24fa39daafcbd879d78168c63259b401125"},
                    {"type": "collection", "id": "5210884d2b3252071a08175a485fc294288cbb6abdbd25321c8fd043d85becf4"},
                    {"type": "collection", "id": "5330a90d47f35ad4484980f52152deb7a4167434e851253a30fb5eae8e812c1e"},
                    {"type": "collection", "id": "55a3d64fad84b8bf795029b1d7f73053b0e087541f5e2913c5c4b4487af303b2"}
                ],
                "meta": {"cursor": "eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"},
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/collections?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/collections",
                    "next": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/collections?limit=20&cursor=eyJsaW1pdCI6IDIwLCAib2Zfc2V0IjogMjB9"
                }
            },
            "campaigns": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/relationships/campaigns?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}/campaigns"
                }
            }
        }
    }
}

ENRICH_IP_API_RESPONSE = {
    "data": {
        "id": IP_ADDRESS,
        "type": "ip_address",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}"
        },
        "attributes": {
            "as_owner": "GOOGLE",
            "network": "8.8.8.0/24",
            "whois": "NetRange: 8.8.8.0 - 8.8.8.255\nCIDR: 8.8.8.0/24\nNetName: GOGL\nNetHandle: NET-8-8-8-0-2\nParent: NET8 (NET-8-0-0-0-0)\nNetType: Direct Allocation\nOriginAS: \nOrganization: Google LLC (GOGL)\nRegDate: 2023-12-28\nUpdated: 2023-12-28\nRef: https://rdap.arin.net/registry/ip/8.8.8.0\nOrgName: Google LLC\nOrgId: GOGL\nAddress: 1600 Amphitheatre Parkway\nCity: Mountain View\nStateProv: CA\nPostalCode: 94043\nCountry: US\nRegDate: 2000-03-30\nUpdated: 2019-10-31\nComment: Please note that the recommended way to file abuse complaints are located in the following links. \nComment: \nComment: To report abuse and illegal activity: https://www.google.com/contact/\nComment: \nComment: For legal requests: http://support.google.com/legal \nComment: \nComment: Regards, \nComment: The Google Team\nRef: https://rdap.arin.net/registry/entity/GOGL\nOrgTechHandle: ZG39-ARIN\nOrgTechName: Google LLC\nOrgTechPhone: +1-650-253-0000 \nOrgTechEmail: arin-contact@google.com\nOrgTechRef: https://rdap.arin.net/registry/entity/ZG39-ARIN\nOrgAbuseHandle: ABUSE5250-ARIN\nOrgAbuseName: Abuse\nOrgAbusePhone: +1-650-253-0000 \nOrgAbuseEmail: network-abuse@google.com\nOrgAbuseRef: https://rdap.arin.net/registry/entity/ABUSE5250-ARIN\n",
            "asn": 15169,
            "last_seen_itw_date": 1755044120,
            "whois_date": 1754827902,
            "first_seen_itw_date": 1409607591,
            "threat_severity": {
                "version": "I3",
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {
                    "has_bad_communicating_files_high": True,
                    "has_bad_communicating_files_medium": True,
                    "belongs_to_bad_collection": True
                },
                "last_analysis_date": "1755044938",
                "level_description": "Severity NONE because it has no detections."
            },
            "last_analysis_date": 1755064038,
            "regional_internet_registry": "ARIN",
            "jarm": "29d3fd00029d29d00042d43d00041d598ac0c1012db967bb1ad0ff2491b3ae",
            "last_https_certificate_date": 1755064050,
            "mandiant_ic_score": 0,
            "tags": [],
            "total_votes": {
                "harmless": 236,
                "malicious": 44
            },
            "continent": "NA",
            "country": "US",
            "reputation": 556,
            "last_modification_date": 1755089280,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 32,
                "harmless": 62,
                "timeout": 0
            },
            "gti_assessment": {
                "threat_score": {"value": 0},
                "verdict": {"value": "VERDICT_BENIGN"},
                "severity": {"value": "SEVERITY_NONE"},
                "contributing_factors": {
                    "pervasive_indicator": True,
                    "normalised_categories": [
                        "phishing",
                        "malware",
                        "phishing",
                        "infostealer",
                        "malware",
                        "control-server"
                    ],
                    "mandiant_analyst_benign": True,
                    "malicious_sandbox_verdict": False,
                    "mandiant_association_report": True,
                    "mandiant_confidence_score": 0,
                    "gti_confidence_score": 0,
                    "google_malware_analysis": True
                },
                "description": "This indicator was determined as benign by a Mandiant analyst and likely poses no threat."
            }
        }
    }
}