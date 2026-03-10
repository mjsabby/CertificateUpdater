namespace CertificateUpdater
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics.CodeAnalysis;
    using System.IO;
    using System.Net.Http;
    using System.Net.Http.Headers;
    using System.Security.Cryptography;
    using System.Security.Cryptography.X509Certificates;
    using System.Text;
    using System.Text.Json;
    using System.Threading.Tasks;

    internal static class Program
    {
        public static async Task<int> Main(string[] args)
        {
            if (args.Length != 3)
            {
                Console.WriteLine("Usage: CertificateUpdater [zoneId] [txtRecordName] [domainName]");
                Console.WriteLine("Example: CertificateUpdater 5c71ae6d57153deda5047fdf15314ef9 _acme-challenge.smb.muks.dev smb.muks.dev");
                Console.WriteLine("Example: CertificateUpdater 8140ffee8d03773ac44aa5b1fcdbd9cd _acme-challenge.sabharwals.net *.sabharwals.net");
                return -1;
            }

            string zoneId = args[0];
            string txtRecordName = args[1];
            string domainName = args[2];

            string? letsencryptAccountPrivateKey = Environment.GetEnvironmentVariable("LETSENCRYPT_ACCOUNT_PRIVATE_KEY");
            if (string.IsNullOrEmpty(letsencryptAccountPrivateKey))
            {
                Console.WriteLine("[ERROR] LETSENCRYPT_ACCOUNT_PRIVATE_KEY environment variable is not set");
                return -2;
            }

            string? letsencryptCertPrivateKey = Environment.GetEnvironmentVariable("LETSENCRYPT_CERT_PRIVATE_KEY");
            if (string.IsNullOrEmpty(letsencryptCertPrivateKey))
            {
                Console.WriteLine("[ERROR] LETSENCRYPT_CERT_PRIVATE_KEY environment variable is not set");
                return -3;
            }

            string? certsDir = Environment.GetEnvironmentVariable("CERTS_DIR");
            if (string.IsNullOrEmpty(certsDir))
            {
                Console.WriteLine("[ERROR] CERTS_DIR environment variable is not set");
                return -4;
            }

            string? apiKey = Environment.GetEnvironmentVariable("CLOUDFLARE_API_KEY");
            if (string.IsNullOrEmpty(apiKey))
            {
                Console.WriteLine("[ERROR] CLOUDFLARE_API_KEY environment variable is not set");
                return -5;
            }

            Console.Write("Fetching directory ... ");
            ACMEDirectory? directory = await GetACMEDirectory("https://acme-v02.api.letsencrypt.org/directory").ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Fetching nonce for new account request ... ");
            string? nonce = await GetNonce(directory.NewNonce).ConfigureAwait(false);
            Console.WriteLine("Done.");

            using ECDsa accountKey = ECDsa.Create();
            accountKey.ImportECPrivateKey(Convert.FromBase64String(letsencryptAccountPrivateKey), out _);
            ECParameters ec = accountKey.ExportParameters(includePrivateParameters: false);
            string? x = Base64UrlEncode(ec.Q.X!);
            string? y = Base64UrlEncode(ec.Q.Y!);

            Console.Write("Creating/Fetching new account request ... ");
            (string _, string accountKid) = await CreateNewEntity(directory.NewAccount, CreateNewAccountPayload(directory.NewAccount, nonce, "certs@muks.dev", accountKey, x, y)).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Fetching nonce for new domain order ... ");
            nonce = await GetNonce(directory.NewNonce).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Submitting new domain order ... ");
            (string responseNewOrder, string orderUrl) = await CreateNewEntity(directory.NewOrder, CreateNewOrderPayload(directory.NewOrder, accountKid, nonce, domainName, accountKey)).ConfigureAwait(false);

            Console.WriteLine("Done.");
            Console.WriteLine();
            Console.WriteLine($"Order Url: {orderUrl}");

            if (!TryGetAuthorizationAndFinalizeUrl(responseNewOrder, out string? finalizeUrl, out string? authorizationUrl))
            {
                Console.WriteLine("[ERROR] Failed to get finalize and authorization URLs");
                Console.WriteLine("[RESPNOSE]");
                Console.WriteLine(responseNewOrder);
                return -5;
            }

            Console.WriteLine($"Authorization Url: {authorizationUrl}");
            Console.WriteLine($"Finalize Url: {finalizeUrl}");
            Console.WriteLine();

            Console.Write("Fetching challenge information ... ");
            string responseAuthorization = await GetUrlContentsAsString(authorizationUrl).ConfigureAwait(false);

            if (!ExtractChallengeInfo(responseAuthorization, out string? token, out string? status, out string? challengeUrl))
            {
                Console.WriteLine("[ERROR] Failed to get challenge information");
                Console.WriteLine("[RESPNOSE]");
                Console.WriteLine(responseAuthorization);
                return -6;
            }

            Console.WriteLine("Done.");

            string zoneApiUrl = string.Format("https://api.cloudflare.com/client/v4/zones/{0}/dns_records", zoneId);

            Console.Write("Fetching Cloudflare zone record id ... ");
            string? recordId = await GetRecordId(zoneApiUrl, apiKey, txtRecordName).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Patching Cloudflare zone record ... ");
            await PatchRecord($"{zoneApiUrl}/{recordId}", apiKey, txtRecordName, CreateTxtRecord(token, x, y)).ConfigureAwait(false);
            Console.WriteLine("Done.");
            Console.WriteLine();

            Console.Write("Sleeping for 60 seconds to allow DNS propogation ... ");
            await Task.Delay(60 * 1000).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Generating nonce for challenge validation ... ");
            nonce = await GetNonce(directory.NewNonce).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Requesting challenge validation ... ");
            (string responseChallenge, _) = await CreateNewEntity(challengeUrl, CreateChallengePayload(challengeUrl, accountKid, nonce, accountKey)).ConfigureAwait(false);
            Console.WriteLine("Done.");

            int attempt = 1;
            while (true)
            {
                Console.Write($"Verifying challenge has been validated ... ");
                responseAuthorization = await GetUrlContentsAsString(authorizationUrl).ConfigureAwait(false);
                if (ExtractChallengeInfo(responseAuthorization, out _, out status, out _))
                {
                    if (string.Equals(status, "invalid", StringComparison.Ordinal))
                    {
                        Console.WriteLine("Failed.");
                        Console.WriteLine("[ERROR]");
                        Console.WriteLine($"{responseAuthorization}");
                        return -7;
                    }

                    if (string.Equals(status, "valid", StringComparison.Ordinal))
                    {
                        Console.WriteLine("Done.");
                        break;
                    }

                    if (string.Equals(status, "pending", StringComparison.Ordinal))
                    {
                        Console.Write("Pending.");
                        if (attempt++ < 5)
                        {
                            Console.WriteLine(" Retrying in 5 seconds ...");
                            await Task.Delay(5000).ConfigureAwait(false);
                        }
                        else
                        {
                            Console.WriteLine(" Retries Exhaused. Failed.");
                            return -8;
                        }
                    }
                }
            }

            Console.Write("Fetching nonce for certificate signing request ... ");
            nonce = await GetNonce(directory.NewNonce).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.Write("Submitting certificate signing request ... ");
            using ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportECPrivateKey(Convert.FromBase64String(letsencryptCertPrivateKey), out _);
            string csrPayload = CreateCertificateSigningRequestPayload(finalizeUrl, accountKid, nonce, $"CN={domainName}, O=Personal, L=Redmond, ST=WA, C=US", accountKey, ecdsa);
            (responseNewOrder, orderUrl) = await CreateNewEntity(finalizeUrl, csrPayload).ConfigureAwait(false);
            Console.WriteLine("Done.");

            if (!TryGetNewOrderCertificateUrl(responseNewOrder, out string? certificateUrl))
            {
                attempt = 1;
                while (true)
                {
                    Console.Write($"Polling Attempt #{attempt} ... ");
                    responseNewOrder = await GetUrlContentsAsString(orderUrl).ConfigureAwait(false);
                    if (TryGetNewOrderCertificateUrl(responseNewOrder, out certificateUrl))
                    {
                        break;
                    }

                    if (attempt++ == 6)
                    {
                        Console.WriteLine("[ERROR] Failed to get valid status information to proceed");
                        Console.WriteLine("[RESPNOSE]");
                        Console.WriteLine($"{responseNewOrder}");
                        return -9;
                    }

                    await Task.Delay(1000).ConfigureAwait(false);
                }
            }

            Console.Write("Fetching certificate ... ");
            string certificate = await GetUrlContentsAsString(certificateUrl).ConfigureAwait(false);
            Console.WriteLine("Done.");

            Console.WriteLine($"Certificate Url: {certificateUrl}");
            Console.WriteLine($"Certificate: {certificate}");

            X509Certificate2Collection certCollection = [];
            certCollection.ImportFromPem(certificate);

            using X509Store store = new(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(new X509Certificate2(certCollection[0].CopyWithPrivateKey(ecdsa).Export(X509ContentType.Pfx, string.Empty), string.Empty, X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet));
            store.Close();

            await File.WriteAllTextAsync(Path.Combine(certsDir, $"{domainName.Replace("*", "_")}.pem"), certificate).ConfigureAwait(false);

            return 0;
        }

        private static async Task<ACMEDirectory> GetACMEDirectory(string directoryUrl)
        {
            using HttpClient client = new();

            HttpResponseMessage directoryResponse = await client.GetAsync(new Uri(directoryUrl)).ConfigureAwait(false);
            directoryResponse.EnsureSuccessStatusCode();
            string directoryJson = await directoryResponse.Content.ReadAsStringAsync().ConfigureAwait(false);

            using JsonDocument doc = JsonDocument.Parse(directoryJson);
            JsonElement root = doc.RootElement;

            string? newAccount = null;
            string? newOrder = null;
            string? newNonce = null;

            foreach (JsonProperty prop in root.EnumerateObject())
            {
                if (prop.NameEquals("newAccount"))
                {
                    newAccount = prop.Value.GetString();
                }

                if (prop.NameEquals("newOrder"))
                {
                    newOrder = prop.Value.GetString();
                }

                if (prop.NameEquals("newNonce"))
                {
                    newNonce = prop.Value.GetString();
                }
            }

            if (newAccount is null || newOrder is null || newNonce is null)
            {
                throw new InvalidDataException("Failed to get directory information");
            }

            return new ACMEDirectory
            {
                NewAccount = newAccount,
                NewOrder = newOrder,
                NewNonce = newNonce
            };
        }

        private static async Task<string> GetNonce(string newNonceUrl)
        {
            using HttpClient client = new();
            using HttpRequestMessage request = new(HttpMethod.Head, newNonceUrl);
            HttpResponseMessage response = await client.SendAsync(request).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            IEnumerable<string> nonceHeaders = response.Headers.GetValues("Replay-Nonce");
            foreach (string nonceHeader in nonceHeaders)
            {
                return nonceHeader;
            }

            throw new InvalidDataException("No nonce found in response headers");
        }

        private static async Task<string> GetUrlContentsAsString(string url)
        {
            using HttpClient client = new();
            HttpResponseMessage response = await client.GetAsync(new Uri(url)).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        }

        private static async Task<(string response, string location)> CreateNewEntity(string newEntityUrl, string payload)
        {
            using HttpClient client = new();
            using HttpRequestMessage request = new()
            {
                Method = HttpMethod.Post,
                RequestUri = new Uri(newEntityUrl),
                Content = new StringContent(payload, new MediaTypeHeaderValue("application/jose+json"))
            };

            HttpResponseMessage response = await client.SendAsync(request).ConfigureAwait(false);
            string data = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

            if (response.Headers.Location is null)
            {
                throw new InvalidDataException("No location header found in response");
            }

            return (data, response.Headers.Location.ToString());
        }

        private static bool TryGetNewOrderCertificateUrl(string responseNewOrder, [NotNullWhen(true)] out string? certificateUrl)
        {
            certificateUrl = null;

            using JsonDocument doc = JsonDocument.Parse(responseNewOrder);
            foreach (JsonProperty item in doc.RootElement.EnumerateObject())
            {
                if (item.NameEquals("certificate"))
                {
                    certificateUrl = item.Value.GetString();
                }
            }

            if (certificateUrl is null)
            {
                return false;
            }

            return true;
        }

        private static bool TryGetAuthorizationAndFinalizeUrl(string responseNewOrder, [NotNullWhen(true)] out string? finalizeUrl, [NotNullWhen(true)] out string? authorizationUrl)
        {
            finalizeUrl = null;
            authorizationUrl = null;

            using JsonDocument doc = JsonDocument.Parse(responseNewOrder);
            foreach (JsonProperty item in doc.RootElement.EnumerateObject())
            {
                if (item.NameEquals("finalize"))
                {
                    finalizeUrl = item.Value.GetString();
                }

                if (item.NameEquals("authorizations"))
                {
                    foreach (JsonElement elem in item.Value.EnumerateArray())
                    {
                        authorizationUrl = elem.GetString();
                    }
                }
            }

            if (finalizeUrl is null || authorizationUrl is null)
            {
                return false;
            }

            return true;
        }

        private static bool ExtractChallengeInfo(string responseAuthorization, [NotNullWhen(true)] out string? token, [NotNullWhen(true)] out string? status, [NotNullWhen(true)] out string? url)
        {
            token = null;
            status = null;
            url = null;

            using JsonDocument doc = JsonDocument.Parse(responseAuthorization);
            foreach (JsonProperty item in doc.RootElement.EnumerateObject())
            {
                if (item.NameEquals("challenges"))
                {
                    foreach (JsonElement e in item.Value.EnumerateArray())
                    {
                        string? typeTmp = default;
                        string? tokenTmp = default;
                        string? statusTmp = default;
                        string? urlTmp = default;

                        foreach (JsonProperty p in e.EnumerateObject())
                        {
                            if (p.NameEquals("type"))
                            {
                                typeTmp = p.Value.GetString()!;
                            }

                            if (p.NameEquals("token"))
                            {
                                tokenTmp = p.Value.GetString()!;
                            }

                            if (p.NameEquals("status"))
                            {
                                statusTmp = p.Value.GetString()!;
                            }

                            if (p.NameEquals("url"))
                            {
                                urlTmp = p.Value.GetString()!;
                            }
                        }

                        if (string.Equals(typeTmp, "dns-01", StringComparison.OrdinalIgnoreCase))
                        {
                            token = tokenTmp!;
                            status = statusTmp!;
                            url = urlTmp!;

                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private static async Task<string?> GetRecordId(string apiUrl, string apiKey, string recordName)
        {
            using HttpClient client = new();
            client.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiKey}");

            HttpResponseMessage response = await client.GetAsync(new Uri(apiUrl)).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

            using JsonDocument doc = JsonDocument.Parse(json);
            foreach (JsonProperty p in doc.RootElement.EnumerateObject())
            {
                if (p.NameEquals("result"))
                {
                    foreach (JsonElement o in p.Value.EnumerateArray())
                    {
                        string? id = null;
                        string? name = null;

                        foreach (JsonProperty r in o.EnumerateObject())
                        {
                            if (r.NameEquals("name"))
                            {
                                name = r.Value.GetString();
                            }

                            if (r.NameEquals("id"))
                            {
                                id = r.Value.GetString();
                            }
                        }

                        if (string.Equals(name, recordName, StringComparison.OrdinalIgnoreCase))
                        {
                            return id;
                        }
                    }
                }
            }

            throw new InvalidDataException("Record not found");
        }

        private static async Task PatchRecord(string apiUrl, string apiKey, string recordName, string recordValue)
        {
            string jsonPayload = $$"""{"type":"TXT","name":"{{recordName}}","content":"{{recordValue}}"}""";

            using HttpClient client = new();
            client.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiKey}");

            using StringContent sc = new(jsonPayload, Encoding.UTF8, "application/json");
            HttpResponseMessage response = await client.PatchAsync(new Uri(apiUrl), sc).ConfigureAwait(false);
            string data = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
        }

        private static string CreateNewAccountPayload(string newAccountUrl, string nonce, string email, ECDsa ecdsa, string x, string y)
        {
            string header = $$"""{"alg":"ES256","jwk":{"alg":"ES256","crv":"P-256","kty":"EC","use":"sig","x":"{{x}}","y":"{{y}}"},"nonce":"{{nonce}}","url":"{{newAccountUrl}}"}""";
            string payload = $$"""{"termsOfServiceAgreed":true,"contact":["mailto:{{email}}"]}""";
            return CreateJWSCompactSerialization(header, payload, ecdsa);
        }

        private static string CreateNewOrderPayload(string newOrderUrl, string kid, string nonce, string domain, ECDsa ecdsa)
        {
            string header = $$"""{"alg":"ES256","kid":"{{kid}}","nonce":"{{nonce}}","url":"{{newOrderUrl}}"}""";
            string payload = $$"""{"identifiers":[{"type":"dns","value":"{{domain}}"}],"profile":"tlsserver"}""";
            return CreateJWSCompactSerialization(header, payload, ecdsa);
        }

        private static string CreateCertificateSigningRequestPayload(string finalizeUrl, string kid, string nonce, string distinguishedName, ECDsa ecdsa, ECDsa certKey)
        {
            string header = $$"""{"alg":"ES256","kid":"{{kid}}","nonce":"{{nonce}}","url":"{{finalizeUrl}}"}""";
            string payload = $$"""{"csr":"{{CreateCertificateSigningRequest(distinguishedName, certKey)}}"}""";
            return CreateJWSCompactSerialization(header, payload, ecdsa);
        }

        private static string CreateChallengePayload(string challengeUrl, string kid, string nonce, ECDsa ecdsa)
        {
            string header = $$"""{"alg":"ES256","kid":"{{kid}}","nonce":"{{nonce}}","url":"{{challengeUrl}}"}""";
            string payload = $$"""{}""";
            return CreateJWSCompactSerialization(header, payload, ecdsa);
        }

        private static string CreateJWSCompactSerialization(string header, string payload, ECDsa ecdsa)
        {
            string base64UrlEncodedHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(header));
            string base64UrlEncodedPayload = Base64UrlEncode(Encoding.UTF8.GetBytes(payload));
            string base64UrlEncodedSignature = Base64UrlEncode(ecdsa.SignData(Encoding.UTF8.GetBytes($"{base64UrlEncodedHeader}.{base64UrlEncodedPayload}"), HashAlgorithmName.SHA256));
            return $$"""{"protected":"{{base64UrlEncodedHeader}}","payload":"{{base64UrlEncodedPayload}}","signature":"{{base64UrlEncodedSignature}}"}""";
        }

        private static string CreateTxtRecord(string token, string x, string y)
        {
            byte[] jwkThumbprint = SHA256.HashData(Encoding.UTF8.GetBytes($$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}"""));
            return Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes($"{token}.{Base64UrlEncode(jwkThumbprint)}")));
        }

        private static string CreateCertificateSigningRequest(string distinguishedName, ECDsa ecdsa) => Base64UrlEncode(new CertificateRequest(new X500DistinguishedName(distinguishedName), ecdsa, HashAlgorithmName.SHA256).CreateSigningRequest());

        private static string Base64UrlEncode(byte[] input) => Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    internal sealed class ACMEDirectory
    {
        public required string NewAccount { get; set; }

        public required string NewOrder { get; set; }

        public required string NewNonce { get; set; }
    }
}