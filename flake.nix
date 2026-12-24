{
  description = "Claude Code hook that keeps secrets out of the model's context";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        version = "0.2.0";
      in
      {
        packages = {
          default = self.packages.${system}.ctxguard;

          # Single static binary, no runtime deps: gitleaks is linked in as a
          # library rather than shelled out to, which is where the speed comes
          # from (~16ms vs ~50ms for a python hook spawning the gitleaks CLI).
          ctxguard = pkgs.buildGoModule {
            pname = "ctxguard";
            inherit version;
            src = self;

            vendorHash = "sha256-OWan5lGVo8ZGQXNHuyiHJLBesiON0zrBJ0bLqa5poaY=";

            # No subPackages: that would limit the check phase to cmd/ctxguard and
            # skip the tests in internal/hook.
            ldflags = [
              "-s"
              "-w"
            ];

            meta = with pkgs.lib; {
              description = "Claude Code hook that keeps secrets out of the model's context";
              homepage = "https://github.com/zach-source/ctxguard";
              license = licenses.mit;
              mainProgram = "ctxguard";
            };
          };
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.gopls
          ];
        };
      }
    );
}
