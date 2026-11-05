using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityServer.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddTransactionsAndVerification : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.RenameColumn(
                name: "ChallengeHash",
                table: "ResourceRegistrations",
                newName: "Challenge");

            migrationBuilder.CreateTable(
                name: "IdentityTransactions",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    UserCodeHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    SecretHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Audience = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    Status = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IdentityTransactions", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_IdentityTransactions_ExpiresAt",
                table: "IdentityTransactions",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_IdentityTransactions_UserCodeHash",
                table: "IdentityTransactions",
                column: "UserCodeHash",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "IdentityTransactions");

            migrationBuilder.RenameColumn(
                name: "Challenge",
                table: "ResourceRegistrations",
                newName: "ChallengeHash");
        }
    }
}
