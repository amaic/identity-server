#:sdk Aspire.AppHost.Sdk@13.6.4
#:property AspireUseCliBundle=true

var builder = DistributedApplication.CreateBuilder(args);

builder.Build().Run();
