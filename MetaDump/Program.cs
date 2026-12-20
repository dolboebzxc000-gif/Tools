using dnlib.DotNet;
using dnlib.DotNet.Emit;

// Lists matching types in dummy-DLL assemblies with their fields, field offsets
// (Cpp2IL injects them as custom attributes), and static flags.

var mode = args[0];
var search = args.Length > 1 ? args[1] : "";
var outPath = args.Length > 2 ? args[2] : "metadump.txt";
var files = args.Length > 3 ? args[3..] : Directory.GetFiles(".", "*.dll")
    .Where(f => !Path.GetFileName(f).StartsWith("System")
             && !Path.GetFileName(f).StartsWith("Microsoft")
             && !Path.GetFileName(f).StartsWith("Unity")
             && !Path.GetFileName(f).StartsWith("dnlib")
             && Path.GetFileName(f) != "MetaDump.dll")
    .Select(f => f).ToArray();

using var writer = new StreamWriter(outPath);

void Walk(TypeDef type)
{
    if (type.FullName.Contains("PrivateImplementationDetails")) return;
    bool match = type.FullName.Contains(search, StringComparison.OrdinalIgnoreCase);
    bool hasInterestingField = false;
    if (!match)
    {
        foreach (var f in type.Fields)
        {
            if (f.Name.ToString().Contains(search, StringComparison.OrdinalIgnoreCase)) { hasInterestingField = true; break; }
        }
        if (!hasInterestingField) return;
    }

    string staticMark = type.FindStaticConstructor() != null ? " [static-ctor]" : "";
    writer.WriteLine($"=== {type.FullName}{staticMark}  (base: {type.BaseType?.FullName ?? "-"})");

    if (type.IsEnum)
    {
        foreach (var f in type.Fields)
            if (f.IsLiteral && f.Constant != null)
                writer.WriteLine($"    const {f.Name} = {f.Constant.Value}");
    }

    foreach (var f in type.Fields)
    {
        string attrs = "";
        foreach (var ca in f.CustomAttributes)
        {
            if (ca.TypeFullName.Contains("FieldOffset"))
                attrs += $" {ca.TypeFullName.Split('.').Last()}({string.Join(",", ca.ConstructorArguments.Select(a => a.Value))})";
            if (ca.TypeFullName.Contains("StaticFieldOffset"))
                attrs += $" StaticOffset({string.Join(",", ca.ConstructorArguments.Select(a => a.Value))})";
        }
        string access = f.IsStatic ? "static" : "inst";
        string ftype = f.FieldType.FullName.Length > 180 ? f.FieldType.FullName[..180] : f.FieldType.FullName;
        string off = "";
        foreach (var ca in f.CustomAttributes)
        {
            if (!ca.TypeFullName.Contains("FieldOffset")) continue;
            var named = ca.NamedArguments.FirstOrDefault(n => n.Name?.ToString() == "Offset");
            if (named != null) off = $" @ {named.Value}";
        }
        writer.WriteLine($"    {access,-6} {ftype} {f.Name}{off}{attrs}");
    }

    if (mode == "attrs")
    {
        foreach (var f in type.Fields)
        {
            foreach (var ca in f.CustomAttributes)
            {
                if (!ca.TypeFullName.Contains("Offset") && !ca.TypeFullName.Contains("Address")) continue;
                var argsStr = string.Join(", ", ca.ConstructorArguments.Select(a => $"{a.Type.FullName}: {a.Value}"));
                var namedStr = string.Join(", ", ca.NamedArguments.Select(a => $"{a.Name}={a.Value}"));
                writer.WriteLine($"    {f.Name} -> {ca.TypeFullName} ({argsStr}) [{namedStr}]");
            }
        }
        foreach (var nested in type.NestedTypes) Walk(nested);
        return;
    }

    if (mode == "methods")
    {
        foreach (var m in type.Methods)
        {
            string rva = m.RVA != 0 ? $" rva=0x{m.RVA:X}" : "";
            string body = m.HasBody && m.Body.Instructions.Count > 0
                ? $" il={m.Body.Instructions.Count}" : "";
            string mattrs = "";
            foreach (var ca in m.CustomAttributes)
                if (ca.TypeFullName.Contains("NativeMethod") || ca.TypeFullName.Contains("Address"))
                    mattrs += $" {ca.TypeFullName.Split('.').Last()}({string.Join(",", ca.ConstructorArguments.Select(a => a.Value))})";
            writer.WriteLine($"    method {m.ReturnType.FullName.Split('.').Last()} {m.Name}({m.Parameters.Count}){rva}{body}{mattrs}");
        }
    }

    foreach (var nested in type.NestedTypes) Walk(nested);
}

foreach (var file in files)
{
    ModuleDefMD mod;
    try { mod = ModuleDefMD.Load(file); }
    catch { continue; }
    foreach (var type in mod.Types) Walk(type);
}
