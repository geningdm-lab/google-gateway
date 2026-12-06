{ lib, python3Packages }:
python3Packages.buildPythonApplication {
  pname = "google-gateway";
  version = (lib.importTOML ../pyproject.toml).project.version;
  pyproject = true;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../pyproject.toml ../google_gateway ../tests ];
  };
  build-system = [ python3Packages.setuptools ];
  # Standard library only: no runtime dependencies.
  nativeCheckInputs = [ python3Packages.pytestCheckHook ];
  pythonImportsCheck = [ "google_gateway" ];
  meta = {
    description = "Narrow Gmail/Drive gateway for OpenClaw agents";
    mainProgram = "google-gateway";
  };
}
