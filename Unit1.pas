unit Unit1;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants,
  System.Classes, Vcl.Graphics, Vcl.Controls, Vcl.Forms, Vcl.Dialogs,
  Vcl.ExtCtrls, Vcl.StdCtrls, PnlTrans,
  IniFiles,
  AESCryptIndy;

type
/// <summary>
/// Formulario principal que maneja la interfaz de usuario para la encriptación y desencriptación de datos.
/// </summary>
TForm1 = class(TForm)
  // Paneles para la interfaz gráfica
  PanelTransparente1: TPanelTransparente; // Panel transparente para la interfaz
  PanelTransparente2: TPanelTransparente; // Otro panel transparente, puede ser decorativo o funcional

  // Botones para las operaciones
  Abrir: TButton; // Botón para abrir un archivo
  Guardar: TButton; // Botón para guardar un archivo
  Descifrar: TButton; // Botón para desencriptar contenido
  Cifrar: TButton; // Botón para encriptar contenido

  // Diálogos de apertura y guardado de archivos
  OpenDialog1: TOpenDialog; // Cuadro de diálogo para abrir un archivo
  SaveDialog1: TOpenDialog; // Cuadro de diálogo para guardar un archivo

  // Elementos para ingresar clave y IV
  IV: TLabeledEdit; // Campo para ingresar el IV (Vector de Inicialización)
  Clave: TLabeledEdit; // Campo para ingresar la clave de encriptación

  // Control de texto para mostrar el contenido
  Memo1: TMemo; // Área de texto para mostrar y editar datos (como texto o hexadecimal)

  // Procedimientos relacionados con las operaciones de cifrado y descifrado
  procedure DescifrarClick(Sender: TObject); // Maneja el clic para desencriptar
  procedure AbrirClick(Sender: TObject); // Maneja el clic para abrir un archivo
  procedure CifrarClick(Sender: TObject); // Maneja el clic para encriptar
  procedure GuardarClick(Sender: TObject); // Maneja el clic para guardar un archivo
  procedure FormCreate(Sender: TObject); // Se ejecuta al crear el formulario
  procedure FormClose(Sender: TObject; var Action: TCloseAction); // Se ejecuta al cerrar el formulario

  private
    // Funciones internas de procesamiento de datos
    function HexToString(const Hex: string): string; // Convierte una cadena hexadecimal a texto
    function BytesToHex(const Bytes: TBytes): string; // Convierte un arreglo de bytes a hexadecimal
    function HexToBytes(const Hex: string): TBytes; // Convierte una cadena hexadecimal a un arreglo de bytes
    function IsValidHex(const S: string): Boolean; // Verifica si una cadena es un valor hexadecimal válido
    procedure CargarUltimaRuta; // Carga la última ruta usada desde la configuración
    procedure GuardarUltimaRuta; // Guarda la última ruta utilizada en la configuración
  public
    UltimaRutaUsada: string; // Ruta de archivo utilizada más recientemente
end;

var
  Form1: TForm1;

implementation

{$R *.dfm}

procedure TForm1.AbrirClick(Sender: TObject);
/// <summary>
/// Maneja el evento de clic en el botón de abrir. Carga un archivo desde el sistema de archivos
/// y lo muestra en el `Memo1`, ya sea como texto o como datos binarios en formato hexadecimal.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente un botón.</param>
/// <remarks>
/// Si el archivo cargado es texto, se muestra directamente en el `Memo1`. Si es un archivo binario,
/// se convierte a hexadecimal y se muestra como tal.
/// La ruta utilizada se recuerda y actualiza mediante `UltimaRutaUsada`.
/// </remarks>
var
  contenido: TFileContent;
begin
  if UltimaRutaUsada = '' then
    UltimaRutaUsada := ExtractFilePath(ParamStr(0)); // Por defecto: carpeta del ejecutable
  OpenDialog1.InitialDir := UltimaRutaUsada;
  if OpenDialog1.Execute then
  begin
    UltimaRutaUsada := ExtractFilePath(OpenDialog1.FileName);
    contenido := LoadFileSmart(OpenDialog1.FileName);
    if contenido.IsText then
      Memo1.Lines.Text := contenido.Text
    else
      Memo1.Lines.Text := BytesToHex(contenido.Bytes);  // Mostrar como HEX si es binario
  end;
end;

procedure TForm1.GuardarClick(Sender: TObject);
/// <summary>
/// Maneja el evento de clic en el botón de guardar. Determina si el contenido del `Memo1` es texto o datos binarios
/// codificados en hexadecimal, y guarda el archivo en consecuencia.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente un botón.</param>
/// <remarks>
/// Si el contenido es válido como hexadecimal, se guarda como binario.
/// En caso contrario, se guarda como texto plano.
/// La ruta utilizada se recuerda y actualiza mediante `UltimaRutaUsada`.
/// </remarks>
var
  contenido: TFileContent;
  hex: string;
begin
  if UltimaRutaUsada = '' then
    UltimaRutaUsada := ExtractFilePath(ParamStr(0)); // Por defecto: carpeta del ejecutable
  SaveDialog1.InitialDir := UltimaRutaUsada;
  if SaveDialog1.Execute then
  begin
    hex := Memo1.Lines.Text;
    UltimaRutaUsada := ExtractFilePath(SaveDialog1.FileName);

    if IsValidHex(hex) then
    begin
      // Guardar como binario
      contenido.IsText := False;
      contenido.Bytes := HexToBytes(hex);
    end
    else
    begin
      // Guardar como texto plano
      contenido.IsText := True;
      contenido.Text := Memo1.Lines.Text;
    end;

    if not SaveFileSmart(SaveDialog1.FileName, contenido) then
      ShowMessage('Error al guardar el archivo.');
  end;
end;

procedure TForm1.CifrarClick(Sender: TObject);
/// <summary>
/// Maneja el evento de clic en el botón de cifrado. Toma el texto del `Memo1`, lo cifra usando AES-256-CBC,
/// y muestra el resultado en formato hexadecimal.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente un botón.</param>
/// <remarks>
/// La clave debe tener exactamente 32 caracteres (64 caracteres hexadecimales),
/// y el IV debe tener 16 caracteres (32 hexadecimales), ambos en UTF-8.
/// El texto original se asume como contenido textual.
/// </remarks>
var
  original, cifrado: TFileContent;
  keyHex, ivHex: string;
begin
  keyHex := StringToHex(Clave.Text);
  ivHex := StringToHex(IV.Text);
  if Length(keyHex) <> 64 then
  begin
    ShowMessage('La clave debe tener exactamente 32 caracteres (UTF-8).');
    Clave.SetFocus; // <- Esto pone el foco en el campo Clave
    Exit
  end;
  if Length(ivHex) <> 32 then
  begin
    ShowMessage('El IV debe tener exactamente 16 caracteres (UTF-8).');
    IV.SetFocus; // <- Esto pone el foco en el campo IV
    Exit
  end;

  original.IsText := True;
  original.Text := Memo1.Lines.Text;
  cifrado := EncryptContentAES256CBC(original, keyHex, ivHex);

  // Convertir a hexadecimal para mostrar de forma segura
  Memo1.Lines.Text := BytesToHex(cifrado.Bytes);
  Memo1.Update;
end;

procedure TForm1.DescifrarClick(Sender: TObject);
/// <summary>
/// Maneja el evento de clic en el botón de descifrado. Convierte los valores hexadecimales de clave e IV,
/// y descifra el contenido mostrado en el `Memo1`.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente un botón.</param>
/// <remarks>
/// La clave debe tener exactamente 32 caracteres (64 caracteres hexadecimales),
/// y el IV debe tener 16 caracteres (32 hexadecimales), ambos en UTF-8.
/// Muestra un mensaje de error si el contenido no es válido o si ocurre una excepción al descifrar.
/// </remarks>
var
  cifrado, descifrado: TFileContent;
  keyHex, ivHex: string;
begin
  keyHex := StringToHex(Clave.Text);
  ivHex := StringToHex(IV.Text);

  if Length(keyHex) <> 64 then
  begin
    ShowMessage('La clave debe tener exactamente 32 caracteres (UTF-8).');
    Clave.SetFocus; // <- Esto pone el foco en el campo Clave
    Exit
  end;
  if Length(ivHex) <> 32 then
  begin
    ShowMessage('El IV debe tener exactamente 16 caracteres (UTF-8).');
    IV.SetFocus; // <- Esto pone el foco en el campo IV
    Exit
  end;

  try
    cifrado.Bytes := HexToBytes(Memo1.Lines.Text);
    cifrado.IsText := False;

    descifrado := DecryptContentAES256CBC(cifrado, keyHex, ivHex);

    if descifrado.IsText then
      Memo1.Lines.Text := descifrado.Text
    else
      ShowMessage('El contenido descifrado no es texto válido.');
  except
    on E: Exception do
      ShowMessage('Error al descifrar: ' + E.Message);
  end;
end;

procedure TForm1.FormClose(Sender: TObject; var Action: TCloseAction);
/// <summary>
/// Se ejecuta al cerrar el formulario. Guarda la última ruta utilizada en el archivo de configuración.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente el formulario.</param>
/// <param name="Action">Define cómo se debe cerrar el formulario (no se modifica en este procedimiento).</param>
begin
  GuardarUltimaRuta
end;

procedure TForm1.FormCreate(Sender: TObject);
/// <summary>
/// Se ejecuta al crear el formulario. Carga la última ruta utilizada y maximiza la ventana principal.
/// </summary>
/// <param name="Sender">Objeto que dispara el evento, normalmente el propio formulario.</param>
begin
  CargarUltimaRuta;
  // Maximiza la ventana
  Self.WindowState := wsMaximized

  // Opcionalmente fuerza repintado
  //Application.ProcessMessages;
  //Self.Repaint;
end;

function TForm1.HexToString(const Hex: string): string;
/// <summary>
/// Convierte una cadena hexadecimal en su representación como cadena de texto ASCII.
/// </summary>
/// <param name="Hex">
/// Cadena de texto que representa una secuencia de bytes en formato hexadecimal (por ejemplo: '48656C6C6F').
/// </param>
/// <returns>
/// Cadena resultante con los caracteres ASCII correspondientes a los valores hexadecimales.
/// </returns>
/// <remarks>
/// Cada par de caracteres hexadecimales se interpreta como un byte (por ejemplo, '48' se convierte en el carácter 'H').
/// La longitud de la cadena de entrada debe ser par; si no lo es, puede causar una excepción.
/// </remarks>
var
  i: Integer;
  b: Byte;
begin
  SetLength(Result, Length(Hex) div 2);
  for i := 0 to (Length(Hex) div 2) - 1 do
  begin
    b := StrToInt('$' + Copy(Hex, i * 2 + 1, 2));
    Result[i + 1] := Char(b);
  end;
end;

function TForm1.BytesToHex(const Bytes: TBytes): string;
/// <summary>
/// Convierte un arreglo de bytes a una cadena hexadecimal.
/// </summary>
/// <param name="Bytes">Arreglo de bytes a convertir.</param>
/// <returns>Una cadena que representa los bytes en formato hexadecimal.</returns>
var
  i: Integer;
begin
  Result := '';
  for i := 0 to Length(Bytes) - 1 do
    Result := Result + IntToHex(Bytes[i], 2);
end;

function TForm1.HexToBytes(const Hex: string): TBytes;
/// <summary>
/// Convierte una cadena hexadecimal en un arreglo de bytes.
/// </summary>
/// <param name="Hex">Cadena hexadecimal que representa los bytes. Debe tener una longitud par.</param>
/// <returns>Un arreglo de bytes correspondiente a la representación hexadecimal.</returns>
var
  i: Integer;
begin
  SetLength(Result, Length(Hex) div 2);
  for i := 0 to Length(Result) - 1 do
    Result[i] := StrToInt('$' + Copy(Hex, i * 2 + 1, 2));
end;

function TForm1.IsValidHex(const S: string): Boolean;
/// <summary>
/// Verifica si una cadena es una representación hexadecimal válida.
/// </summary>
/// <param name="S">Cadena a validar.</param>
/// <returns>
/// True si la cadena tiene una longitud par y solo contiene caracteres hexadecimales válidos (0-9, A-F, a-f);
/// False en caso contrario.
/// </returns>
var
  i: Integer;
begin
  Result := (Length(S) mod 2 = 0);
  if not Result then Exit;

  for i := 1 to Length(S) do
    if not CharInSet(S[i], ['0'..'9', 'A'..'F', 'a'..'f']) then
    begin
      Result := False;
      Break;
    end;
end;

procedure TForm1.CargarUltimaRuta;
/// <summary>
/// Carga la última ruta utilizada desde el archivo de configuración `config.ini`.
/// </summary>
/// <remarks>
/// Si la ruta guardada no existe o está vacía, se asigna la carpeta del ejecutable como ruta por defecto.
/// </remarks>
var
  ini: TIniFile;
  iniPath: string;
begin
  iniPath := ExtractFilePath(ParamStr(0)) + 'config.ini';
  ini := TIniFile.Create(iniPath);
  try
    UltimaRutaUsada := ini.ReadString('Preferencias', 'UltimaRuta', '');
    if (UltimaRutaUsada = '') or (not DirectoryExists(UltimaRutaUsada)) then
      UltimaRutaUsada := ExtractFilePath(ParamStr(0)); // Carpeta del ejecutable si no hay válida
  finally
    ini.Free;
  end;
end;

procedure TForm1.GuardarUltimaRuta;
/// <summary>
/// Guarda la última ruta utilizada en el archivo de configuración `config.ini`.
/// </summary>
/// <remarks>
/// La ruta se almacena en la sección 'Preferencias' con la clave 'UltimaRuta'.
/// </remarks>

var
  ini: TIniFile;
  iniPath: string;
begin
  iniPath := ExtractFilePath(ParamStr(0)) + 'config.ini';
  ini := TIniFile.Create(iniPath);
  try
    ini.WriteString('Preferencias', 'UltimaRuta', UltimaRutaUsada);
  finally
    ini.Free;
  end;
end;

end.