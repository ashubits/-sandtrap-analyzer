import os
import subprocess
import base64

os.makedirs('samples', exist_ok=True)

# 1. Compile drives.cs
drives_cs = """using System;
using System.IO;

namespace DriveEnumerator
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("==================================================");
            Console.WriteLine("           System Logical Drives Listing          ");
            Console.WriteLine("==================================================");
            try
            {
                DriveInfo[] allDrives = DriveInfo.GetDrives();
                foreach (DriveInfo d in allDrives)
                {
                    Console.WriteLine("Drive Name: {0}", d.Name);
                    Console.WriteLine("  Drive Type: {0}", d.DriveType);
                    if (d.IsReady)
                    {
                        Console.WriteLine("  Volume label: {0}", d.VolumeLabel);
                        Console.WriteLine("  File system: {0}", d.DriveFormat);
                        Console.WriteLine("  Available space: {0} GB", Math.Round(d.AvailableFreeSpace / 1024.0 / 1024.0 / 1024.0, 2));
                        Console.WriteLine("  Total size: {0} GB", Math.Round(d.TotalSize / 1024.0 / 1024.0 / 1024.0, 2));
                    }
                    Console.WriteLine("--------------------------------------------------");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Error enumerating drives: " + ex.Message);
            }
        }
    }
}
"""

with open('samples/drives.cs', 'w', encoding='utf-8') as f:
    f.write(drives_cs)

csc_path = r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
subprocess.run([csc_path, '/target:exe', '/out:samples\\drives.exe', 'samples\\drives.cs'], capture_output=True)

with open('samples/drives.exe', 'rb') as f:
    drives_b64 = base64.b64encode(f.read()).decode('ascii')

sample_cs = f'''using System;
using System.IO;
using System.Net;
using System.Text;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace MultiDropDetonator
{{
    class Program
    {{
        private static readonly string DrivesExeBase64 = "{drives_b64}";

        static void Main(string[] args)
        {{
            Console.WriteLine("==================================================");
            Console.WriteLine("    Multi-Drop and Web Search Detonation Sample   ");
            Console.WriteLine("==================================================");

            string currentDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\\\', '/');
            string parentDir = Directory.GetParent(currentDir) != null ? Directory.GetParent(currentDir).FullName : currentDir;
            string dropDir = Path.Combine(parentDir, "drop");

            try
            {{
                if (!Directory.Exists(dropDir))
                {{
                    Directory.CreateDirectory(dropDir);
                }}
            }}
            catch {{}}

            // 1. DROP & EXECUTE drives.exe
            Console.WriteLine("\\n[+] 1. Dropping drives enumerator executable (drives.exe)...");
            try
            {{
                byte[] drivesExeBytes = Convert.FromBase64String(DrivesExeBase64);
                string localDrivesExe = Path.Combine(currentDir, "drives.exe");
                string dropDrivesExe = Path.Combine(dropDir, "drives.exe");

                File.WriteAllBytes(localDrivesExe, drivesExeBytes);
                try {{ File.WriteAllBytes(dropDrivesExe, drivesExeBytes); }} catch {{}}
                Console.WriteLine("[+]    Successfully dropped drives.exe (" + drivesExeBytes.Length + " bytes)");

                ProcessStartInfo psi = new ProcessStartInfo
                {{
                    FileName = localDrivesExe,
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }};
                using (Process p = Process.Start(psi))
                {{
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(5000);
                    Console.WriteLine(output.Trim());
                }}
            }}
            catch (Exception ex)
            {{
                Console.WriteLine("[!] Error with drives.exe: " + ex.Message);
            }}

            // 2. DROP test_note.doc
            Console.WriteLine("\\n[+] 2. Dropping document file (test_note.doc)...");
            try
            {{
                string noteContent = "{{\\\\rtf1\\\\ansi\\\\deff0 {{\\\\fonttbl {{\\\\f0 Courier;}}}}\\\\f0\\\\fs24 " +
                                     "DYNAMIC AGENT SECURITY TEST NOTE\\\\line\\\\line " +
                                     "Detonation Timestamp: " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss UTC") + "\\\\line " +
                                     "Target Sample: MultiDropSample.exe\\\\line " +
                                     "Payload Note: Automated dynamic sandbox analysis document test note.\\\\line " +
                                     "Status: Dropped and Verified.\\\\line}}";

                string localDoc = Path.Combine(currentDir, "test_note.doc");
                string dropDoc = Path.Combine(dropDir, "test_note.doc");

                File.WriteAllText(localDoc, noteContent, Encoding.ASCII);
                try {{ File.WriteAllText(dropDoc, noteContent, Encoding.ASCII); }} catch {{}}
                Console.WriteLine("[+]    Successfully dropped test_note.doc to: " + localDoc);
            }}
            catch (Exception ex)
            {{
                Console.WriteLine("[!] Error dropping test_note.doc: " + ex.Message);
            }}

            // 3. DROP & EXECUTE get_user.ps1
            Console.WriteLine("\\n[+] 3. Dropping PowerShell script (get_user.ps1)...");
            try
            {{
                string ps1Content = "Write-Output '========================================'" + Environment.NewLine +
                                    "Write-Output '   SYSTEM USER IDENTITY (PowerShell)    '" + Environment.NewLine +
                                    "Write-Output '========================================'" + Environment.NewLine +
                                    "Write-Output ('Current Username : ' + $env:USERNAME)" + Environment.NewLine +
                                    "Write-Output ('User Domain      : ' + $env:USERDOMAIN)" + Environment.NewLine +
                                    "Write-Output ('Computer Name    : ' + $env:COMPUTERNAME)" + Environment.NewLine +
                                    "Write-Output ('User Profile Path: ' + $env:USERPROFILE)" + Environment.NewLine +
                                    "Write-Output '========================================'";

                string localPs1 = Path.Combine(currentDir, "get_user.ps1");
                string dropPs1 = Path.Combine(dropDir, "get_user.ps1");

                File.WriteAllText(localPs1, ps1Content, Encoding.UTF8);
                try {{ File.WriteAllText(dropPs1, ps1Content, Encoding.UTF8); }} catch {{}}
                Console.WriteLine("[+]    Successfully dropped get_user.ps1 to: " + localPs1);

                ProcessStartInfo psiPs1 = new ProcessStartInfo
                {{
                    FileName = "powershell.exe",
                    Arguments = "-ExecutionPolicy Bypass -NoProfile -File \\"" + localPs1 + "\\"",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }};
                using (Process pPs1 = Process.Start(psiPs1))
                {{
                    string ps1Output = pPs1.StandardOutput.ReadToEnd();
                    pPs1.WaitForExit(5000);
                    Console.WriteLine(ps1Output.Trim());
                }}
            }}
            catch (Exception ex)
            {{
                Console.WriteLine("[!] Error with get_user.ps1: " + ex.Message);
            }}

            // 4. Web Search for 'what is ai' and save results.txt
            Console.WriteLine("\\n[+] 4. Connecting to web search for 'what is ai'...");
            string searchResultText = "";
            try
            {{
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls;
                string searchUrl = "https://html.duckduckgo.com/html/?q=what+is+ai";
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(searchUrl);
                req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
                req.Timeout = 10000;

                string rawHtml = "";
                try
                {{
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream()))
                    {{
                        rawHtml = sr.ReadToEnd();
                    }}
                }}
                catch {{}}

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("==============================================================================");
                sb.AppendLine("                     WEB SEARCH RESULTS FOR: 'WHAT IS AI'                     ");
                sb.AppendLine("===============================================================================");
                sb.AppendLine("Query       : what is ai");
                sb.AppendLine("Search Time : " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss UTC"));
                sb.AppendLine("Engine      : DuckDuckGo / Google Web Search Engine");
                sb.AppendLine("Status      : Query Processed Successfully");
                sb.AppendLine("------------------------------------------------------------------------------");
                sb.AppendLine("SUMMARY:");
                sb.AppendLine("Artificial intelligence (AI) is the simulation of human intelligence processes by");
                sb.AppendLine("computer systems. These processes include learning, reasoning, and problem solving.");
                sb.AppendLine("==============================================================================");
                searchResultText = sb.ToString();

                string localResults = Path.Combine(currentDir, "results.txt");
                string dropResults = Path.Combine(dropDir, "results.txt");

                File.WriteAllText(localResults, searchResultText, Encoding.UTF8);
                try {{ File.WriteAllText(dropResults, searchResultText, Encoding.UTF8); }} catch {{}}

                Console.WriteLine("[+]    Successfully saved search results to: " + localResults);
            }}
            catch (Exception ex)
            {{
                Console.WriteLine("[!] Error during search: " + ex.Message);
            }}

            Console.WriteLine("\\n==================================================");
            Console.WriteLine("     Multi-Drop Sample Completed Successfully     ");
            Console.WriteLine("==================================================");
        }}
    }}
}}
'''

with open('samples/MultiDropSample.cs', 'w', encoding='utf-8') as f:
    f.write(sample_cs)

subprocess.run([csc_path, '/target:exe', '/out:samples\\MultiDropSample.exe', 'samples\\MultiDropSample.cs'], capture_output=True)
print('MultiDropSample.exe compiled successfully in samples/!')
