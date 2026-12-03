// I_Mortal retired path-configured launcher; no imports or config access.
// Sensitive operations require the accepted immutable native launch/IPC boundary.
// Public UI navigation does not depend on this unapproved CLI entry point.
process.stderr.write('NATIVE_IMMUTABLE_LAUNCHER_REQUIRED\n');
process.exitCode=1;
