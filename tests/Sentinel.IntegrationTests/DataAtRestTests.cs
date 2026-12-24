using Sentinel.PluginHost.Checks;

namespace Sentinel.IntegrationTests;

// V63: PRIV-05 estático — declarações de colunas por framework (DataModelScanner) e classificação em repouso.
// Testes de unidade, sem container.
public sealed class DataAtRestTests
{
    private static DataModelScanner.Column Col(IReadOnlyList<DataModelScanner.Column> columns, string name) => Assert.Single(columns, column => column.Name == name);

    [Fact]
    public void Sql_le_create_table_e_alter_com_cifra_e_tipo_binario()
    {
        var columns = DataModelScanner.Scan("db/schema.sql", """
            -- usuarios
            CREATE TABLE IF NOT EXISTS public.users (
              id serial PRIMARY KEY,
              email varchar(255) NOT NULL,
              cpf varchar(11),
              card_number varbinary(256),
              ssn nvarchar(11) ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = CEK1, ENCRYPTION_TYPE = DETERMINISTIC, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256'),
              CONSTRAINT users_email UNIQUE (email)
            );
            ALTER TABLE users ADD COLUMN diagnosis text;
            """);
        Assert.Equal(6, columns.Count);
        Assert.Equal(4, Col(columns, "email").Line);
        Assert.Equal("users", Col(columns, "email").Table);
        Assert.Null(Col(columns, "cpf").Protection);
        Assert.Equal("binary", Col(columns, "card_number").Protection);
        Assert.Equal("encrypted", Col(columns, "ssn").Protection);
        Assert.Equal(10, Col(columns, "diagnosis").Line);
        Assert.DoesNotContain(columns, column => column.Name.Equals("CONSTRAINT", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Prisma_reconhece_anotacao_encrypted_e_bytes()
    {
        var columns = DataModelScanner.Scan("prisma/schema.prisma", """
            model User {
              id        Int     @id @default(autoincrement())
              email     String  @unique
              taxId     String? /// @encrypted
              biometricTemplate Bytes
              @@index([email])
            }
            """);
        Assert.Equal(4, columns.Count);
        Assert.Equal(3, Col(columns, "email").Line);
        Assert.Equal("encrypted", Col(columns, "taxId").Protection);
        Assert.Equal("binary", Col(columns, "biometricTemplate").Protection);
    }

    [Fact]
    public void Django_e_sqlalchemy_leem_campos_do_modelo()
    {
        var django = DataModelScanner.Scan("clinic/models.py", """
            from django.db import models
            from encrypted_model_fields.fields import EncryptedCharField

            class Patient(models.Model):
                name = models.CharField(max_length=100)
                diagnosis = models.TextField()
                cpf = EncryptedCharField(max_length=11)

                def __str__(self):
                    return self.name
            """);
        Assert.Equal(3, django.Count);
        Assert.Equal(6, Col(django, "diagnosis").Line);
        Assert.Equal("encrypted", Col(django, "cpf").Protection);
        Assert.Equal("Patient", Col(django, "cpf").Table);

        var alchemy = DataModelScanner.Scan("app/models.py", """
            class Account(Base):
                __tablename__ = "accounts"
                id = Column(Integer, primary_key=True)
                iban = Column(String(34))
                api_key: Mapped[str] = mapped_column(StringEncryptedType(String, key))
                password = Column(String(128))
            """);
        Assert.Equal(4, alchemy.Count);
        Assert.Equal("accounts", Col(alchemy, "iban").Table);
        Assert.Equal("String", Col(alchemy, "iban").Type);
        Assert.Equal("encrypted", Col(alchemy, "api_key").Protection);
    }

    [Fact]
    public void Rails_le_create_table_e_add_column_e_encrypts_do_modelo()
    {
        var columns = DataModelScanner.Scan("db/migrate/20260101_create_users.rb", """
            class CreateUsers < ActiveRecord::Migration[7.1]
              def change
                create_table :users do |t|
                  t.string :email, null: false
                  t.string :ssn
                  t.column :health_record, :text
                  t.references :company
                  t.timestamps
                end
                add_column :users, :passport, :string
              end
            end
            """);
        Assert.Equal(["email", "ssn", "health_record", "passport"], columns.Select(column => column.Name));
        Assert.Equal("text", Col(columns, "health_record").Type);
        Assert.Equal(10, Col(columns, "passport").Line);
        var encrypted = new HashSet<string>();
        DataModelScanner.CollectEncryptedNames("class User < ApplicationRecord\n  encrypts :ssn, :passport\nend\n", encrypted);
        Assert.Equal(["ssn", "passport"], encrypted);
    }

    [Fact]
    public void Laravel_le_blueprint_e_casts()
    {
        var columns = DataModelScanner.Scan("database/migrations/2026_01_01_create_patients.php", """
            <?php
            Schema::create('patients', function (Blueprint $table) {
                $table->id();
                $table->string('cpf', 11);
                $table->text('allergies')->nullable();
                $table->string('phone');
                $table->index('cpf');
            });
            """);
        Assert.Equal(["cpf", "allergies", "phone"], columns.Select(column => column.Name));
        Assert.All(columns, column => Assert.Equal("patients", column.Table));
        var encrypted = new HashSet<string>(); var hashing = new SortedSet<string>();
        const string model = "protected $casts = ['allergies' => 'encrypted', 'password' => 'hashed'];";
        DataModelScanner.CollectEncryptedNames(model, encrypted);
        DataModelScanner.CollectPasswordHashing(model, hashing);
        Assert.Equal(["allergies"], encrypted);
        Assert.Contains("cast hashed", hashing);
    }

    [Fact]
    public void TypeOrm_e_mongoose_leem_colunas_e_campos_cifrados()
    {
        var typeorm = DataModelScanner.Scan("src/customer.entity.ts", """
            @Entity('customers')
            export class Customer {
              @PrimaryGeneratedColumn()
              id: number;

              @Column({ type: 'varchar', transformer: new EncryptionTransformer(key) })
              nationalId: string;

              @Column()
              email!: string;

              @Column({ type: 'bytea' })
              fingerprintTemplate: Buffer;
            }
            """);
        Assert.Equal(["nationalId", "email", "fingerprintTemplate"], typeorm.Select(column => column.Name));
        Assert.All(typeorm, column => Assert.Equal("customers", column.Table));
        Assert.Equal("encrypted", Col(typeorm, "nationalId").Protection);
        Assert.Equal("binary", Col(typeorm, "fingerprintTemplate").Protection);
        Assert.Equal(10, Col(typeorm, "email").Line);

        const string mongoose = """
            const mongoose = require('mongoose');
            const UserSchema = new mongoose.Schema({
              email: { type: String, required: true },
              'creditCard': String,
              address: { street: String, city: String },
            });
            UserSchema.plugin(mongooseFieldEncryption, { fields: ['creditCard'], secret: process.env.KEY });
            """;
        var fields = DataModelScanner.Scan("models/user.js", mongoose);
        Assert.Equal(["email", "creditCard", "address"], fields.Select(column => column.Name));
        Assert.All(fields, column => Assert.Equal("UserSchema", column.Table));
        Assert.All(fields, column => Assert.Equal("mongoose", column.Framework));
        var encrypted = new HashSet<string>();
        DataModelScanner.CollectEncryptedNames(mongoose, encrypted);
        Assert.Equal(["creditcard"], encrypted);
    }

    [Fact]
    public void Jpa_e_ef_core_leem_campos_com_anotacoes()
    {
        var java = DataModelScanner.Scan("src/main/java/Employee.java", """
            @Entity
            @Table(name = "employees")
            public class Employee {
                @Id
                private Long id;

                @Convert(converter = CryptoConverter.class)
                private String socialSecurityNumber;

                @Column(name = "blood_type")
                private String bloodType;

                private static final long serialVersionUID = 1L;
            }
            """);
        Assert.Equal(["id", "socialSecurityNumber", "bloodType"], java.Select(column => column.Name));
        Assert.All(java, column => Assert.Equal("employees", column.Table));
        Assert.Equal("encrypted", Col(java, "socialSecurityNumber").Protection);
        Assert.Null(Col(java, "bloodType").Protection);

        var kotlin = DataModelScanner.Scan("src/main/kotlin/Card.kt", "@Entity\nclass Card(\n    @Id val id: Long,\n    val cardNumber: String,\n)\n");
        Assert.Equal(["id", "cardNumber"], kotlin.Select(column => column.Name));
        Assert.Equal("Card", Col(kotlin, "cardNumber").Table);

        const string csharp = """
            public class AppDbContext : DbContext
            {
                public DbSet<Customer> Customers => Set<Customer>();
                protected override void OnModelCreating(ModelBuilder builder) =>
                    builder.Entity<Customer>().Property(c => c.TaxId).IsEncrypted();
            }

            [Table("customers")]
            public class Customer
            {
                public int Id { get; set; }
                public string TaxId { get; set; } = "";
                [Encrypted] public string Diagnosis { get; set; } = "";
                public string Religion { get; set; } = "";
                public byte[] FaceTemplate { get; set; } = [];
            }
            """;
        var entities = new HashSet<string>();
        DataModelScanner.CollectEntityNames("Data/AppDbContext.cs", csharp, entities);
        Assert.Equal(["Customer"], entities);
        var ef = DataModelScanner.EfCore("Data/AppDbContext.cs", csharp, entities);
        Assert.Equal(["Id", "TaxId", "Diagnosis", "Religion", "FaceTemplate"], ef.Select(column => column.Name));
        Assert.All(ef, column => Assert.Equal("customers", column.Table));
        Assert.Equal(12, Col(ef, "TaxId").Line);
        Assert.Equal("encrypted", Col(ef, "Diagnosis").Protection);
        Assert.Null(Col(ef, "Religion").Protection); // o atributo da propriedade anterior não vaza para esta
        Assert.Equal("binary", Col(ef, "FaceTemplate").Protection);
        var encrypted = new HashSet<string>();
        DataModelScanner.CollectEncryptedNames(csharp, encrypted);
        Assert.Equal(["taxid"], encrypted);
    }

    [Fact]
    public void Classificacao_em_repouso_separa_sensivel_senha_credencial_e_dado_comum()
    {
        DataModelScanner.Column C(string table, string name, string? protection = null) => new("db/schema.sql", 1, "sql", table, name, "text", protection);
        var columns = new[]
        {
            C("users", "email"), C("users", "cpf"), C("users", "encrypted_ssn"), C("users", "password_digest"), C("users", "password"),
            C("users", "api_token"), C("users", "face_template", "binary"), C("users", "passport"), C("users", "session_id"),
            C("password_reset_tokens", "token"), C("users", "religion"), C("users", "status"),
        };
        var none = PrivacyCheck.ClassifyColumns(columns, new HashSet<string> { "passport" }, []);
        PrivacyCheck.AtRestItem Item(string name) => Assert.Single(none, item => item.Column == name);
        Assert.Equal(("personal", "none"), (Item("email").Kind, Item("email").Protection));
        Assert.Equal(("sensitive", "none"), (Item("cpf").Kind, Item("cpf").Protection));
        Assert.Equal("encrypted", Item("encrypted_ssn").Protection);
        Assert.Equal(("password", "hashed"), (Item("password_digest").Kind, Item("password_digest").Protection));
        Assert.Equal(("password", "none"), (Item("password").Kind, Item("password").Protection));
        Assert.Equal(("credential", "none"), (Item("api_token").Kind, Item("api_token").Protection));
        Assert.Equal("binary", Item("face_template").Protection);
        Assert.Equal("encrypted", Item("passport").Protection);
        Assert.Equal("hashed", Item("token").Protection);
        Assert.DoesNotContain(none, item => item.Column is "session_id" or "status");

        Assert.Equal("Medium", PrivacyCheck.AtRestFailure(Item("cpf"), anyHashing: false)?.Severity);
        Assert.Equal("Medium", PrivacyCheck.AtRestFailure(Item("religion"), anyHashing: false)?.Severity);
        Assert.Equal("Low", PrivacyCheck.AtRestFailure(Item("face_template"), anyHashing: false)?.Severity);
        Assert.Equal("Medium", PrivacyCheck.AtRestFailure(Item("password"), anyHashing: false)?.Severity);
        Assert.Equal("Low", PrivacyCheck.AtRestFailure(Item("api_token"), anyHashing: false)?.Severity);
        Assert.Null(PrivacyCheck.AtRestFailure(Item("email"), anyHashing: false));
        Assert.Null(PrivacyCheck.AtRestFailure(Item("passport"), anyHashing: false));

        // Com uso de biblioteca de hash de senha no código, a coluna "password" passa a contar como protegida.
        var hashed = PrivacyCheck.ClassifyColumns(columns, new HashSet<string>(), ["bcrypt"]);
        Assert.Equal("hash-library", Assert.Single(hashed, item => item.Column == "password").Protection);
        Assert.Null(PrivacyCheck.AtRestFailure(Assert.Single(hashed, item => item.Column == "password"), anyHashing: true));
    }

    [Theory]
    [InlineData("var hash = BCrypt.Net.BCrypt.HashPassword(password);", true)]
    [InlineData("gem 'bcrypt', '~> 3.1'", true)]
    [InlineData("from argon2 import PasswordHasher", true)]
    [InlineData("$hash = password_hash($pw, PASSWORD_DEFAULT);", true)]
    [InlineData("import hashlib\ndigest = hashlib.md5(data).hexdigest()", false)]
    public void Uso_de_hash_de_senha_e_reconhecido(string content, bool expected)
    {
        var indicators = new SortedSet<string>();
        DataModelScanner.CollectPasswordHashing(content, indicators);
        Assert.Equal(expected, indicators.Count > 0);
    }
}
