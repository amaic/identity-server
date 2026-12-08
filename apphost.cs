#:sdk Aspire.AppHost.Sdk@17.0.1
#:property AspireUseCliBundle=true
#:package Aspire.Hosting.Dotnet@17.0.1
#:package Aspire.Hosting.PostgreSQL@17.0.1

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
