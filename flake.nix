{
  description = "Narrow Gmail/Drive gateway for OpenClaw agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        google-gateway = pkgs.callPackage ./nix/package.nix { };
        default = google-gateway;
      });

      nixosModules.default = import ./nix/module.nix self;

      checks = forAll (pkgs: {
        # The package build runs the unit tests (nix/package.nix).
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        # The module evaluates in a minimal NixOS system.
        module = (nixpkgs.lib.nixosSystem {
          inherit (pkgs.stdenv.hostPlatform) system;
          modules = [
            self.nixosModules.default
            {
              boot.isContainer = true;
              system.stateVersion = "26.05";
              users.groups.openclaw = { };
              services.google-gateway = {
                enable = true;
                profiles.example = { account = "someone@example.com"; main_agent = "main"; telegram_user_id = 1; };
              };
            }
          ];
        }).config.system.build.toplevel;
      });

      formatter = forAll (pkgs: pkgs.nixpkgs-fmt);
    };
}
