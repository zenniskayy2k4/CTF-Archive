import subprocess
from pathlib import Path

cwd = Path.cwd()

packages = [
    "",
    "pb",
    "proto",
    "rpc",
    "secure",
    "secure_rpc",
    "securerpc",
    "securepb",
    "secure.rpc",
    "secure_rpc.pb",
    "cert",
    "certs",
    "auth",
    "authpb",
    "enrollment",
    "enrollmentpb",
    "data",
    "datapb",
    "ctf",
    "challenge",
    "api",
    "api.v1",
    "main",
    "server",
    "service",
    "services",
    "app",
    "grpc",
    "internal",
    "mainpb",
]

service_names = [
    "DataService",
    "FlagService",
    "SecureService",
    "RPCService",
]

proto_template = """syntax = "proto3";
{package_line}

service {service_name} {{
  rpc GetFlag (GetFlagRequest) returns (GetFlagResponse);
}}

message GetFlagRequest {{}}

message GetFlagResponse {{
  string flag = 1;
  string message = 2;
  string data = 3;
}}
"""

for pkg in packages:
    for svc in service_names:
        package_line = f"package {pkg};" if pkg else ""
        Path("tmp_getflag.proto").write_text(
            proto_template.format(package_line=package_line, service_name=svc),
            encoding="utf-8",
        )

        full_service = f"{pkg}.{svc}" if pkg else svc
        method = f"{full_service}/GetFlag"

        cmd = [
            "docker", "run", "--rm",
            "-v", f"{cwd}\\CA_local.crt:/CA.crt:ro",
            "-v", f"{cwd}\\client.crt:/client.crt:ro",
            "-v", f"{cwd}\\client.key:/client.key:ro",
            "-v", f"{cwd}\\tmp_getflag.proto:/tmp_getflag.proto:ro",
            "fullstorydev/grpcurl",
            "-max-time", "3",
            "-cacert", "/CA.crt",
            "-cert", "/client.crt",
            "-key", "/client.key",
            "-authority", "localhost",
            "-import-path", "/",
            "-proto", "tmp_getflag.proto",
            "-d", "{}",
            "host.docker.internal:50051",
            method,
        ]

        print(f"\n===== TRY {method} =====")
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        out = p.stdout.decode(errors="replace")
        print(out)

        if "unknown service" not in out:
            print(f"\n[+] FOUND NON-UNKNOWN-SERVICE: {method}")
            raise SystemExit