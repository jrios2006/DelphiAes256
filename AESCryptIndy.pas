// AESCryptIndy.pas
unit AESCryptIndy;

{
  Unidad: AESCryptIndy

  Descripción:
    Esta unidad proporciona funciones para cifrar y descifrar contenido
    utilizando el algoritmo AES-256 en modo CBC, a través de la biblioteca
    OpenSSL (libeay32.dll). Es compatible tanto con archivos como con contenido
    en memoria (texto o binario), encapsulado mediante el tipo TFileContent.

  Requisitos:
    - OpenSSL (libeay32.dll) debe estar disponible en el sistema o en el mismo
      directorio que el ejecutable.

  Tipos:
    - TFileContent: Estructura para manejar contenido de archivos en memoria,
      diferenciando entre texto y datos binarios.

  Funciones públicas:
    - EncryptAES256CBC:
        Cifra un archivo de entrada y genera un archivo de salida cifrado.
    - DecryptAES256CBC:
        Descifra un archivo cifrado y genera el archivo de salida original.
    - LoadFileSmart:
        Carga un archivo y determina si su contenido es texto legible o binario,
        devolviendo un TFileContent.
    - SaveFileSmart:
        Guarda un TFileContent en un archivo. Detecta si debe escribirse como
        texto o como datos binarios.
    - StringToHex:
        Convierte una cadena de texto a su representación hexadecimal.
    - EncryptContentAES256CBC:
        Cifra un objeto TFileContent y devuelve un nuevo TFileContent cifrado.
    - DecryptContentAES256CBC:
        Descifra un objeto TFileContent cifrado y devuelve el contenido original.

  Limitaciones:
    - El tamaño máximo de archivo soportado está limitado por la memoria disponible.
    - El contenido debe ajustarse al tamaño de bloque AES (rellenado automático
      gestionado por OpenSSL).
    - Las claves (Key) y vectores de inicialización (IV) deben proporcionarse en
      formato hexadecimal de 64 y 32 caracteres respectivamente (para AES-256 y CBC).
}

interface

uses
  Windows, SysUtils, Classes;

type
  PByte = ^Byte;
  PInteger = ^Integer;

  TFileContent = record
    IsText: Boolean;     // True si el contenido es texto legible
    Text: string;        // Contenido como texto si IsText = True
    Bytes: TBytes;       // Contenido en bruto si IsText = False
  end;

{
  Convierte una cadena de texto a su representación hexadecimal.

  Parámetros:
    S - Cadena de entrada (texto plano).

  Devuelve:
    Cadena en formato hexadecimal correspondiente a los bytes UTF-8 de la cadena original.

  Ejemplo:
    StringToHex('Hola') devuelve: '486F6C61'

  Nota:
    Es útil para convertir claves o IV introducidos como texto a formato hexadecimal
    antes de pasarlos a funciones como EncryptAES256CBC.
}
function StringToHex(const S: string): string;

{
  Cifra un archivo utilizando AES-256-CBC.
  Parámetros:
    InFile  - Ruta del archivo de entrada (sin cifrar).
    OutFile - Ruta donde se guardará el archivo cifrado.
    Key     - Clave de cifrado en formato hexadecimal (64 caracteres = 32 bytes).
    IVHex   - Vector de inicialización en formato hexadecimal (32 caracteres = 16 bytes).
  Devuelve:
    True si se cifró correctamente; False en caso de error.
}
function EncryptAES256CBC(const InFile, OutFile: string; const Key, IVHex: string): Boolean;

{
  Descifra un archivo utilizando AES-256-CBC.
  Parámetros:
    InFile  - Ruta del archivo cifrado.
    OutFile - Ruta donde se guardará el archivo descifrado.
    Key     - Clave de cifrado en formato hexadecimal (64 caracteres = 32 bytes).
    IVHex   - Vector de inicialización en formato hexadecimal (32 caracteres = 16 bytes).
  Devuelve:
    True si se descifró correctamente; False en caso de error.
}
function DecryptAES256CBC(const InFile, OutFile: string; const Key, IVHex: string): Boolean;

{
  Carga el contenido de un archivo y determina automáticamente si es texto o binario.

  Parámetros:
    FileName - Ruta completa del archivo a cargar.

  Devuelve:
    Un registro TFileContent con el contenido del archivo:
      - Si es texto legible en UTF-8, se almacena en el campo Text (IsText = True).
      - Si contiene datos binarios, se almacena en Bytes (IsText = False).

  Limitaciones:
    - La función solo intenta decodificar como texto si el tamaño es menor o igual a 10 MB.
    - Archivos mayores se tratan automáticamente como binarios para evitar problemas de rendimiento.
    - No se lanza excepción; si la carga falla, ambos campos quedan vacíos.

  Uso:
    var
      FC: TFileContent;
    begin
      FC := LoadFileSmart('ejemplo.txt');
      if FC.IsText then
        ShowMessage(FC.Text)
      else
        // procesar FC.Bytes
    end;
}
function LoadFileSmart(const FileName: string): TFileContent;

{
  Guarda el contenido de un TFileContent en un fichero.

  Parámetros:
    FileName - Ruta del archivo donde guardar el contenido.
    Content  - Objeto TFileContent con el contenido a guardar.

  Comportamiento:
    - Si Content.IsText = True, guarda el contenido como texto UTF-8 (sin BOM).
    - Si Content.IsText = False, guarda el contenido en binario (Bytes).

  Devuelve:
    True si la operación fue exitosa, False si ocurrió un error.
}
function SaveFileSmart(const FileName: string; const Content: TFileContent): Boolean;


{
  Cifra un contenido en memoria usando AES-256-CBC y devuelve el resultado también en memoria.

  Parámetros:
    Content - Objeto TFileContent con el contenido original.
    KeyHex  - Clave AES en hexadecimal (64 caracteres para AES-256).
    IVHex   - Vector de inicialización en hexadecimal (32 caracteres para AES-256 CBC).

  Devuelve:
    Un nuevo TFileContent con los datos cifrados en Bytes (IsText = False).

  Nota:
    Se utiliza codificación UTF-8 si Content es textual.
}
function EncryptContentAES256CBC(const Content: TFileContent; const KeyHex, IVHex: string): TFileContent;

{
  Descifra un contenido cifrado en memoria (formato binario) usando AES-256-CBC.

  Parámetros:
    Content - TFileContent que contiene los datos cifrados en Bytes.
    KeyHex  - Clave AES en hexadecimal.
    IVHex   - Vector de inicialización en hexadecimal.

  Devuelve:
    Un nuevo TFileContent con el resultado descifrado.
    Si el resultado parece texto UTF-8 válido, se guarda como texto (IsText = True).

  Nota:
    El campo Content.IsText se ignora; solo se usa Content.Bytes.
}
function DecryptContentAES256CBC(const Content: TFileContent; const KeyHex, IVHex: string): TFileContent;

implementation

uses
  IdSSLOpenSSL;

const
  LIB_NAME = 'libeay32.dll';

type
  PEVP_CIPHER = Pointer;
  PEVP_CIPHER_CTX = Pointer;

function EVP_aes_256_cbc: PEVP_CIPHER; cdecl; external LIB_NAME;
function EVP_CIPHER_CTX_new: PEVP_CIPHER_CTX; cdecl; external LIB_NAME;
procedure EVP_CIPHER_CTX_free(ctx: PEVP_CIPHER_CTX); cdecl; external LIB_NAME;
function EVP_EncryptInit_ex(ctx: PEVP_CIPHER_CTX; cipher: PEVP_CIPHER; impl: Pointer;
  key: PByte; iv: PByte): Integer; cdecl; external LIB_NAME;
function EVP_EncryptUpdate(ctx: PEVP_CIPHER_CTX; out_: PByte; outl: PInteger;
  in_: PByte; inl: Integer): Integer; cdecl; external LIB_NAME;
function EVP_EncryptFinal_ex(ctx: PEVP_CIPHER_CTX; outm: PByte; outl: PInteger): Integer; cdecl; external LIB_NAME;
function EVP_DecryptInit_ex(ctx: PEVP_CIPHER_CTX; cipher: PEVP_CIPHER; impl: Pointer;
  key: PByte; iv: PByte): Integer; cdecl; external LIB_NAME;
function EVP_DecryptUpdate(ctx: PEVP_CIPHER_CTX; out_: PByte; outl: PInteger;
  in_: PByte; inl: Integer): Integer; cdecl; external LIB_NAME;
function EVP_DecryptFinal_ex(ctx: PEVP_CIPHER_CTX; outm: PByte; outl: PInteger): Integer; cdecl; external LIB_NAME;

{
  Convierte una cadena hexadecimal en un arreglo de bytes (TBytes).

  Parámetros:
    Hex - Cadena en formato hexadecimal. Debe tener una longitud par (cada byte = 2 caracteres).

  Devuelve:
    Un arreglo de bytes correspondiente a la representación binaria del texto hexadecimal.

  Ejemplo:
    HexToBytes('0A1B2C') devuelve: [10, 27, 44]

  Nota:
    No realiza validación de formato. Si la cadena no tiene longitud par o contiene caracteres no hexadecimales,
    puede lanzar una excepción (StrToInt fallará).
}
function HexToBytes(const Hex: string): TBytes;
var
  i: Integer;
begin
  SetLength(Result, Length(Hex) div 2);
  for i := 0 to High(Result) do
    Result[i] := StrToInt('$' + Copy(Hex, i * 2 + 1, 2));
end;

function StringToHex(const S: string): string;
var
  Bytes: TBytes;
  i: Integer;
begin
  Bytes := TEncoding.UTF8.GetBytes(S);
  Result := '';
  for i := 0 to High(Bytes) do
    Result := Result + IntToHex(Bytes[i], 2);
end;

function EncryptAES256CBC(const InFile, OutFile: string; const Key, IVHex: string): Boolean;
var
  InStream, OutStream: TMemoryStream;
  Ctx: PEVP_CIPHER_CTX;
  KeyBytes, IVBytes: TBytes;
  InBuf, OutBuf: array[0..4095] of Byte;
  InLen, OutLen, FinalLen: Integer;
  OutLenPtr: Integer;
begin
  Result := False;
  KeyBytes := HexToBytes(Key);
  IVBytes := HexToBytes(IVHex);

  InStream := TMemoryStream.Create;
  OutStream := TMemoryStream.Create;
  try
    InStream.LoadFromFile(InFile);
    Ctx := EVP_CIPHER_CTX_new;
    try
      if EVP_EncryptInit_ex(Ctx, EVP_aes_256_cbc, nil, @KeyBytes[0], @IVBytes[0]) <> 1 then
        Exit;
      InStream.Position := 0;
      while InStream.Position < InStream.Size do
      begin
        InLen := InStream.Read(InBuf, SizeOf(InBuf));
        if EVP_EncryptUpdate(Ctx, @OutBuf, @OutLenPtr, @InBuf, InLen) <> 1 then
          Exit;
        OutStream.Write(OutBuf, OutLenPtr);
      end;
      if EVP_EncryptFinal_ex(Ctx, @OutBuf, @FinalLen) <> 1 then
        Exit;
      OutStream.Write(OutBuf, FinalLen);
      OutStream.SaveToFile(OutFile);
      Result := True;
    finally
      EVP_CIPHER_CTX_free(Ctx);
    end;
  finally
    InStream.Free;
    OutStream.Free;
  end;
end;

function DecryptAES256CBC(const InFile, OutFile: string; const Key, IVHex: string): Boolean;
var
  InStream, OutStream: TMemoryStream;
  Ctx: PEVP_CIPHER_CTX;
  KeyBytes, IVBytes: TBytes;
  InBuf, OutBuf: array[0..4095] of Byte;
  InLen, OutLen, FinalLen: Integer;
  OutLenPtr: Integer;
begin
  Result := False;
  KeyBytes := HexToBytes(Key);
  IVBytes := HexToBytes(IVHex);

  InStream := TMemoryStream.Create;
  OutStream := TMemoryStream.Create;
  try
    InStream.LoadFromFile(InFile);
    Ctx := EVP_CIPHER_CTX_new;
    try
      if EVP_DecryptInit_ex(Ctx, EVP_aes_256_cbc, nil, @KeyBytes[0], @IVBytes[0]) <> 1 then
        Exit;
      InStream.Position := 0;
      while InStream.Position < InStream.Size do
      begin
        InLen := InStream.Read(InBuf, SizeOf(InBuf));
        if EVP_DecryptUpdate(Ctx, @OutBuf, @OutLenPtr, @InBuf, InLen) <> 1 then
          Exit;
        OutStream.Write(OutBuf, OutLenPtr);
      end;
      if EVP_DecryptFinal_ex(Ctx, @OutBuf, @FinalLen) <> 1 then
        Exit;
      OutStream.Write(OutBuf, FinalLen);
      OutStream.SaveToFile(OutFile);
      Result := True;
    finally
      EVP_CIPHER_CTX_free(Ctx);
    end;
  finally
    InStream.Free;
    OutStream.Free;
  end;
end;

function LoadFileSmart(const FileName: string): TFileContent;
const
  TEXT_DETECTION_LIMIT = 10 * 1024 * 1024; // 10 MB
var
  FS: TFileStream;
  Buffer: TBytes;
  S: string;
begin
  FillChar(Result, SizeOf(Result), 0);
  if not FileExists(FileName) then
    Exit;

  FS := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    SetLength(Buffer, FS.Size);
    FS.ReadBuffer(Buffer[0], FS.Size);
    Result.Bytes := Buffer;

    if FS.Size <= TEXT_DETECTION_LIMIT then
    begin
      try
        SetString(S, PChar(nil), 0);
        S := TEncoding.UTF8.GetString(Buffer);
        if S <> '' then
        begin
          Result.Text := S;
          Result.IsText := True;
        end;
      except
        // Si falla la conversión, asumimos que es binario
        Result.IsText := False;
      end;
    end;
  finally
    FS.Free;
  end;
end;

function SaveFileSmart(const FileName: string; const Content: TFileContent): Boolean;
var
  FS: TFileStream;
  Bytes: TBytes;
begin
  Result := False;
  try
    if Content.IsText then
    begin
      Bytes := TEncoding.UTF8.GetBytes(Content.Text); // sin BOM
    end
    else
    begin
      Bytes := Content.Bytes;
    end;

    FS := TFileStream.Create(FileName, fmCreate);
    try
      if Length(Bytes) > 0 then
        FS.WriteBuffer(Bytes[0], Length(Bytes));
    finally
      FS.Free;
    end;
    Result := True;
  except
    // Puedes registrar el error o manejarlo según tus necesidades
    Result := False;
  end;
end;

function EncryptContentAES256CBC(const Content: TFileContent; const KeyHex, IVHex: string): TFileContent;
var
  Ctx: PEVP_CIPHER_CTX;
  KeyBytes, IVBytes, InputBytes, OutputBytes: TBytes;
  OutLen, FinalLen, OutLenPtr: Integer;
  OutBuf: array[0..4095] of Byte;
  InStream, OutStream: TMemoryStream;
  InLen: Integer;
begin
  Result.IsText := False;
  Result.Text := '';
  Result.Bytes := nil;

  KeyBytes := HexToBytes(KeyHex);
  IVBytes := HexToBytes(IVHex);

  // Preparar los datos de entrada como bytes
  if Content.IsText then
    InputBytes := TEncoding.UTF8.GetBytes(Content.Text)
  else
    InputBytes := Content.Bytes;

  InStream := TMemoryStream.Create;
  OutStream := TMemoryStream.Create;
  try
    InStream.WriteBuffer(InputBytes[0], Length(InputBytes));
    InStream.Position := 0;

    Ctx := EVP_CIPHER_CTX_new;
    try
      if EVP_EncryptInit_ex(Ctx, EVP_aes_256_cbc, nil, @KeyBytes[0], @IVBytes[0]) <> 1 then
        Exit;

      while InStream.Position < InStream.Size do
      begin
        InLen := InStream.Read(OutBuf, SizeOf(OutBuf));
        if EVP_EncryptUpdate(Ctx, @OutBuf, @OutLenPtr, @OutBuf, InLen) <> 1 then
          Exit;
        OutStream.Write(OutBuf, OutLenPtr);
      end;

      if EVP_EncryptFinal_ex(Ctx, @OutBuf, @FinalLen) <> 1 then
        Exit;
      OutStream.Write(OutBuf, FinalLen);

      SetLength(OutputBytes, OutStream.Size);
      OutStream.Position := 0;
      OutStream.ReadBuffer(OutputBytes[0], OutStream.Size);

      Result.Bytes := OutputBytes;
    finally
      EVP_CIPHER_CTX_free(Ctx);
    end;
  finally
    InStream.Free;
    OutStream.Free;
  end;
end;

function DecryptContentAES256CBC(const Content: TFileContent; const KeyHex, IVHex: string): TFileContent;
var
  Ctx: PEVP_CIPHER_CTX;
  KeyBytes, IVBytes, OutputBytes: TBytes;
  InStream, OutStream: TMemoryStream;
  InLen, OutLenPtr, FinalLen: Integer;
  InBuf, OutBuf: array[0..4095] of Byte;
begin
  Result.IsText := False;
  Result.Text := '';
  Result.Bytes := nil;

  if Length(Content.Bytes) = 0 then
    Exit;

  KeyBytes := HexToBytes(KeyHex);
  IVBytes := HexToBytes(IVHex);

  InStream := TMemoryStream.Create;
  OutStream := TMemoryStream.Create;
  try
    InStream.WriteBuffer(Content.Bytes[0], Length(Content.Bytes));
    InStream.Position := 0;

    Ctx := EVP_CIPHER_CTX_new;
    try
      if EVP_DecryptInit_ex(Ctx, EVP_aes_256_cbc, nil, @KeyBytes[0], @IVBytes[0]) <> 1 then
        Exit;

      while InStream.Position < InStream.Size do
      begin
        InLen := InStream.Read(InBuf, SizeOf(InBuf));
        if EVP_DecryptUpdate(Ctx, @OutBuf, @OutLenPtr, @InBuf, InLen) <> 1 then
          Exit;
        OutStream.Write(OutBuf, OutLenPtr);
      end;

      if EVP_DecryptFinal_ex(Ctx, @OutBuf, @FinalLen) <> 1 then
        Exit;
      OutStream.Write(OutBuf, FinalLen);

      SetLength(OutputBytes, OutStream.Size);
      OutStream.Position := 0;
      OutStream.ReadBuffer(OutputBytes[0], OutStream.Size);
      Result.Bytes := OutputBytes;

      try
        Result.Text := TEncoding.UTF8.GetString(OutputBytes);
        Result.IsText := True;
      except
        Result.IsText := False;
      end;
    finally
      EVP_CIPHER_CTX_free(Ctx);
    end;
  finally
    InStream.Free;
    OutStream.Free;
  end;
end;


end.

