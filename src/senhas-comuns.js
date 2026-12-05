// Palavras-base das senhas mais usadas e vazadas (PT-BR e EN). A checagem remove
// números e símbolos do começo/fim e troca "leetspeak" (@→a, 0→o, 3→e...), então
// "Senha@123", "P@ssw0rd1" e "Brasil#2026" caem aqui.
export const SENHAS_COMUNS = new Set(`
senha minhasenha novasenha mudarsenha trocarsenha senhasegura senhaforte mudar trocar mudeme
password passw0rd passwd pass senhas segredo secret segura seguranca seguro
admin administrador administrator root toor guest convidado user usuario login acesso entrar sistema
default padrao changeme teste test testando demo exemplo empresa trabalho
qwerty qwertyuiop qwert asdf asdfgh asdfghjkl zxcvbn zxcvbnm abc abcd abcdef abcdefg abcdefgh
iloveyou teamo amor amorzinho meuamor amormeu paixao vida minhavida
brasil brazil flamengo corinthians palmeiras saopaulo santos vasco gremio cruzeiro botafogo
fluminense internacional atletico bahia sport futebol football soccer baseball basketball
jesus deus deusefiel jesuscristo cristo familia mae pai filho filha
gabriel lucas matheus mateus pedro joao jose maria juliana fernanda camila beatriz rafael
felipe carlos daniel eduardo gustavo leonardo marcelo rodrigo thiago bruna amanda larissa
dragon monkey master shadow superman batman princess princesa sunshine letmein welcome bemvindo
starwars pokemon naruto minecraft google facebook instagram whatsapp microsoft windows
michael jordan charlie freedom whatever trustno hello ola olamundo
`.split(/\s+/).filter(Boolean));
