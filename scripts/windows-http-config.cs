using System;
using System.Collections;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Winlin
{
    // Read-only HTTP.sys interop for the PowerShell provisioner on x64 Windows.
    // Each call owns its native buffers and initialization reference; no pointers escape.
    public static class HttpConfiguration
    {
        private const uint InitializeConfiguration = 2;
        private const uint InsufficientBuffer = 122;
        private const uint MoreData = 234;

        // HTTPAPI_VERSION is passed by value to initialize configuration access.
        [StructLayout(LayoutKind.Sequential)]
        private struct ApiVersion
        {
            public ushort Major;
            public ushort Minor;
        }

        // Both exact-query structures contain a query kind, borrowed key pointer, and token.
        [StructLayout(LayoutKind.Sequential)]
        private struct ConfigurationQuery
        {
            public int QueryKind;
            public IntPtr Key;
            public uint Token;
        }

        // HTTP_SERVICE_CONFIG_SSL_PARAM borrows its strings/hash from the result buffer.
        [StructLayout(LayoutKind.Sequential)]
        private struct SslParameters
        {
            public uint HashLength;
            public IntPtr Hash;
            public Guid ApplicationId;
            public IntPtr StoreName;
            public uint CertificateCheckMode;
            public uint RevocationFreshnessTime;
            public uint RevocationRetrievalTimeout;
            public IntPtr CtlIdentifier;
            public IntPtr CtlStoreName;
            public uint Flags;
        }

        // HTTP_SERVICE_CONFIG_SSL_SET begins with a sockaddr pointer, then aligned parameters.
        [StructLayout(LayoutKind.Sequential)]
        private struct SslBinding
        {
            public IntPtr Address;
            public SslParameters Parameters;
        }

        // HTTP_SERVICE_CONFIG_URLACL_SET borrows its URL and SDDL from the result buffer.
        [StructLayout(LayoutKind.Sequential)]
        private struct UrlReservation
        {
            public IntPtr Url;
            public IntPtr SecurityDescriptor;
        }

        // Acquire one HTTP configuration API reference without starting a request queue.
        [DllImport("httpapi.dll", ExactSpelling = true)]
        private static extern uint HttpInitialize(ApiVersion version, uint flags, IntPtr reserved);

        // Release the reference acquired for this query.
        [DllImport("httpapi.dll", ExactSpelling = true)]
        private static extern uint HttpTerminate(uint flags, IntPtr reserved);

        // Query documented binary records instead of parsing incomplete or localized netsh output.
        [DllImport("httpapi.dll", ExactSpelling = true)]
        private static extern uint HttpQueryServiceConfiguration(
            IntPtr service, int configurationId, ref ConfigurationQuery input, uint inputLength,
            IntPtr output, uint outputLength, out uint requiredLength, IntPtr overlapped);

        // Read a specific IPv4 TLS binding; null means that exact binding does not exist.
        public static Hashtable GetSslBinding(string address, int port)
        {
            IPAddress ip = IPAddress.Parse(address);
            if (ip.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new ArgumentException("HTTP.sys provisioning requires an IPv4 address.");
            }

            SocketAddress socketAddress = new IPEndPoint(ip, port).Serialize();
            IntPtr key = Marshal.AllocHGlobal(socketAddress.Size);
            try
            {
                // SocketAddress supplies the native family and network-order port/address bytes.
                for (int index = 0; index < socketAddress.Size; index++)
                {
                    Marshal.WriteByte(key, index, socketAddress[index]);
                }
                return Query(1, key, address + ":" + port, DecodeSslBinding);
            }
            finally
            {
                Marshal.FreeHGlobal(key);
            }
        }

        // Read a specific URL reservation without changing its permissions.
        public static Hashtable GetUrlReservation(string url)
        {
            IntPtr key = Marshal.StringToHGlobalUni(url);
            try
            {
                return Query(2, key, url, DecodeUrlReservation);
            }
            finally
            {
                Marshal.FreeHGlobal(key);
            }
        }

        // Preserve error codes and endpoint context; access failures must never look like absence.
        private static Exception QueryError(uint status, string endpoint)
        {
            return new Win32Exception(
                checked((int)status), "HTTP.sys configuration query for " + endpoint +
                " failed: " + new Win32Exception(checked((int)status)).Message);
        }

        // Only documented not-found statuses authorize the provisioner to create a resource.
        private static bool IsMissing(uint status)
        {
            return status == 2 || status == 259 || status == 1168;
        }

        // Own initialization and result storage through decoding, including error cleanup.
        private static Hashtable Query(
            int configurationId, IntPtr key, string endpoint, Func<IntPtr, Hashtable> decode)
        {
            uint status = HttpInitialize(new ApiVersion { Major = 2, Minor = 0 },
                                        InitializeConfiguration, IntPtr.Zero);
            if (status != 0)
            {
                throw QueryError(status, endpoint);
            }

            IntPtr buffer = IntPtr.Zero;
            Exception primaryFailure = null;
            try
            {
                ConfigurationQuery query = new ConfigurationQuery { QueryKind = 0, Key = key };
                uint inputLength = checked((uint)Marshal.SizeOf(typeof(ConfigurationQuery)));
                uint requiredLength;
                status = HttpQueryServiceConfiguration(
                    IntPtr.Zero, configurationId, ref query, inputLength,
                    IntPtr.Zero, 0, out requiredLength, IntPtr.Zero);
                if (IsMissing(status))
                {
                    return null;
                }
                if (status == 0)
                {
                    throw new InvalidOperationException(
                        "HTTP.sys returned no configuration buffer for " + endpoint + ".");
                }

                // A concurrent configuration change can resize the record between query calls.
                for (int attempt = 0; attempt < 4; attempt++)
                {
                    if (status != InsufficientBuffer && status != MoreData)
                    {
                        throw QueryError(status, endpoint);
                    }
                    if (buffer != IntPtr.Zero)
                    {
                        Marshal.FreeHGlobal(buffer);
                        buffer = IntPtr.Zero;
                    }
                    uint capacity = requiredLength;
                    buffer = Marshal.AllocHGlobal(checked((int)capacity));
                    status = HttpQueryServiceConfiguration(
                        IntPtr.Zero, configurationId, ref query, inputLength,
                        buffer, capacity, out requiredLength, IntPtr.Zero);
                    if (IsMissing(status))
                    {
                        return null;
                    }
                    if (status == 0)
                    {
                        return decode(buffer);
                    }
                }
                throw QueryError(status, endpoint);
            }
            catch (Exception error)
            {
                primaryFailure = error;
                throw;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
                uint cleanupStatus = HttpTerminate(InitializeConfiguration, IntPtr.Zero);
                if (cleanupStatus != 0)
                {
                    if (primaryFailure == null)
                    {
                        throw QueryError(cleanupStatus, endpoint);
                    }
                    Console.Error.WriteLine("HTTP.sys query cleanup failed for " + endpoint +
                                            ": " + QueryError(cleanupStatus, endpoint).Message);
                }
            }
        }

        // Copy values before the owning query frees the native result buffer.
        private static Hashtable DecodeSslBinding(IntPtr buffer)
        {
            SslBinding binding = (SslBinding)Marshal.PtrToStructure(buffer, typeof(SslBinding));
            SslParameters parameters = binding.Parameters;
            byte[] hash = new byte[checked((int)parameters.HashLength)];
            Marshal.Copy(parameters.Hash, hash, 0, hash.Length);
            Hashtable values = new Hashtable(StringComparer.OrdinalIgnoreCase);
            values["certhash"] = BitConverter.ToString(hash).Replace("-", "");
            values["appid"] = parameters.ApplicationId.ToString("B");
            string store = Marshal.PtrToStringUni(parameters.StoreName);
            values["certstorename"] = String.IsNullOrEmpty(store) ? "MY" : store;

            // These masks are HTTP_SERVICE_CONFIG_SSL_FLAG_* values from the Windows SDK.
            SetFlag(values, "dsmapperusage", parameters.Flags, 0x0001);
            SetFlag(values, "clientcertnegotiation", parameters.Flags, 0x0002);
            SetFlag(values, "reject", parameters.Flags, 0x0008);
            SetFlag(values, "disablehttp2", parameters.Flags, 0x0010);
            SetFlag(values, "disablequic", parameters.Flags, 0x0020);
            SetFlag(values, "disabletls13", parameters.Flags, 0x0040);
            SetFlag(values, "disablelegacytls", parameters.Flags, 0x0400);
            SetFlag(values, "disabletls12", parameters.Flags, 0x1000);
            return values;
        }

        // Normalize native flag bits to the existing provisioner's comparison vocabulary.
        private static void SetFlag(Hashtable values, string name, uint flags, uint mask)
        {
            values[name] = (flags & mask) != 0 ? "enable" : "disable";
        }

        // Return an owned SDDL string, not a pointer into the temporary native result.
        private static Hashtable DecodeUrlReservation(IntPtr buffer)
        {
            UrlReservation reservation =
                (UrlReservation)Marshal.PtrToStructure(buffer, typeof(UrlReservation));
            return new Hashtable(StringComparer.OrdinalIgnoreCase)
            {
                { "sddl", Marshal.PtrToStringUni(reservation.SecurityDescriptor) }
            };
        }
    }
}
