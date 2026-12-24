{
  description = "AWS Verified Access OAuth cookie manager and generic MCP server launcher";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-25.11";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      mkPackage =
        pkgs:
        pkgs.python3Packages.buildPythonApplication {
          pname = "ava-mcp";
          version = "0.1.1";
          src = self;
          pyproject = true;

          build-system = [ pkgs.python3Packages.setuptools ];

          pythonImportsCheck = [ "ava_mcp" ];

          checkPhase = ''
            runHook preCheck
            python3 -m unittest discover -s tests -p 'test_*.py' -v
            runHook postCheck
          '';

          meta = with pkgs.lib; {
            description = "AWS Verified Access OAuth cookie manager and generic MCP server launcher";
            homepage = "https://github.com/awill1988/ava-mcp";
            license = licenses.mit;
            mainProgram = "ava-mcp";
            platforms = platforms.unix;
          };
        };
    in
    {
      overlays.default = final: _prev: {
        ava-mcp = mkPackage final;
      };

      packages = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          pkg = mkPackage pkgs;
        in
        {
          ava-mcp = pkg;
          default = pkg;
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.ava-mcp}/bin/ava-mcp";
          meta = self.packages.${system}.ava-mcp.meta;
        };
      });

      checks = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          pkg = self.packages.${system}.ava-mcp;
        in
        {
          tests =
            pkgs.runCommand "ava-mcp-tests"
              {
                nativeBuildInputs = [
                  pkgs.python3
                  pkgs.coreutils
                  pkgs.gnugrep
                ];
              }
              ''
                PYTHONPATH="${self}/src" python3 -m unittest discover -s "${self}/tests" -p 'test_*.py' -v
                tmpdir="$(mktemp -d)"
                env -u PYTHONPATH AVA_MCP_BROWSER="${pkgs.coreutils}/bin/false" \
                  "${pkg}/bin/ava-mcp" --state-dir "$tmpdir" login --detach \
                  --perimeter https://staff.example.com --timeout 2
                for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
                  if grep -q "session:" "$tmpdir/sign-in.log" 2>/dev/null; then
                    break
                  fi
                  sleep 0.2
                done
                cat "$tmpdir/sign-in.log"
                if grep -q "No module named ava_mcp" "$tmpdir/sign-in.log"; then
                  echo "detached login failed to import ava_mcp under Nix wrapper" >&2
                  exit 1
                fi
                grep -q "session: failed" "$tmpdir/sign-in.log"
                touch "$out"
              '';
          format = pkgs.runCommand "ava-mcp-format" { nativeBuildInputs = [ pkgs.nixfmt-rfc-style ]; } ''
            nixfmt --check "${self}/flake.nix" </dev/null
            touch "$out"
          '';
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.python3
              pkgs.ruff
              pkgs.nixfmt-rfc-style
            ];
          };
        }
      );

      formatter = forAllSystems (system: (import nixpkgs { inherit system; }).nixfmt-rfc-style);
    };
}
