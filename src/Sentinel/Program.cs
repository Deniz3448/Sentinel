// Sentinel - command-line password security toolkit.
// The real work lives in CommandRouter; this file is only the entry point.
using System.Globalization;
using Sentinel.Cli;

// Format numbers the same way on every machine, regardless of system locale.
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

return CommandRouter.Run(args);
