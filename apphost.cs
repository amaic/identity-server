#:sdk Aspire.AppHost.Sdk@13.6.4
#:property AspireUseCliBundle=true
#:package Aspire.Hosting.Dotnet@13.6.4-preview.1.26523.11
#:package Aspire.Hosting.PostgreSQL@13.6.4

var builder = DistributedApplication.CreateBuilder(args);

var postgres = builder.AddPostgres("postgres")
    .WithImageTag("17.6")
    .WithDataVolume();
var identityDatabase = postgres.AddDatabase("identitydb");

var identityServer = builder.AddDotnetProject(
        "identity-server",
        "./src/IdentityServer.Server/IdentityServer.Server.csproj")
    .WithReference(identityDatabase)
    .WaitFor(identityDatabase)
    .WithHttpsEndpoint()
    .WithExternalHttpEndpoints();
identityServer.WithEnvironment("Identity__Issuer", identityServer.GetEndpoint("https"));

builder.Build().Run();
