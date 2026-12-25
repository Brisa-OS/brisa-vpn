/*
 * vpn-fortinet 1.0: VPN SSL do FortiGate, tela touch nativa (substitui o painel em terminal, 28/11:
 * perguntas campo a campo no xterm eram inusáveis no toque).
 * Campos: Servidor (aceita "https://host:porta" colado do FortiClient), Usuário, Senha (mascarada,
 * só na memória; nunca gravada). Botão Conectar/Desconectar, estado ao vivo e "confiar no
 * certificado?" em botões. Por baixo: script "vpn" (salvar | ligar | confiar | estado).
 * Com um campo em edição: modo compacto (só o campo, no alto, acima do teclado virtual — o Matchbox
 * não encolhe a janela quando o teclado abre, e o teclado cobria o campo).
 * Código 2FA (opcional): vai como --otp. Vazio: o FortiGate pode usar a notificação do FortiToken
 * (aprovar no celular durante a conexão).
 * 1.1 (15/12): textos traduzíveis (idioma.h; as mensagens do script "vpn" também: catálogo vpn-fortinet).
 */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <cairo/cairo-xlib.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>
#include "estacao.h"
#include "idioma.h"
/* mensagens "ERRO ..." do script vpn (fica em português): traduzidas aqui pela chave; só para o extrator */
static __attribute__((unused)) const char *MSG_DO_SCRIPT[] = {N_("falta configurar o servidor"),
    N_("o FortiGate pediu o código do FortiToken: preencha o campo Código"),
    N_("o FortiGate não respondeu à autenticação: se usa FortiToken, aprove a notificação no celular (ou digite o código)"),
    N_("não conectou (veja /tmp/vpn.log)")};

#define NC 4
static const char *ROT[NC] = {N_("Servidor"), N_("Usuário"), N_("Senha"), N_("Código 2FA")};
static char campo_v[NC][160];
static int foco = -1;                                 /* campo em edição (-1 = nenhum) */
static char estado[160] = "desligada", msg[200], cert[80];
static Display *d; static Window win; static int W = 800, H = 451, scr;
static cairo_surface_t *sup; static cairo_t *cr;
static time_t sair_em;   /* conectou: fecha sozinho (a VPN fica em segundo plano, cadeado na barra), 29/11 */
static pid_t filho; static int fd_filho = -1; static char buf_filho[512]; static int nbuf;

static void le_cmd(const char *cmd, char *o, size_t n) {
    o[0] = 0; FILE *p = popen(cmd, "r"); if (!p) return;
    if (fgets(o, n, p)) o[strcspn(o, "\n")] = 0;
    pclose(p);
}
static void atualiza_estado(void) { if (!filho) le_cmd("vpn estado 2>/dev/null", estado, sizeof estado); }
static void carrega_conf(void) {
    char h[120], p[16];
    le_cmd("vpn campo host", h, sizeof h); le_cmd("vpn campo port", p, sizeof p);
    if (h[0]) snprintf(campo_v[0], sizeof campo_v[0], "%s%s%s", h, p[0] && strcmp(p, "443") ? ":" : "", p[0] && strcmp(p, "443") ? p : "");
    le_cmd("vpn campo username", campo_v[1], sizeof campo_v[1]);
}
static void teclado(const char *a) { char c[64]; snprintf(c, sizeof c, "teclado %s", a); est_executa(c); }
static void foca(int i) { if (i != 2) est_ver_senha = 0; foco = i; if (i >= 0) est_foca(d, win); if (i >= 0) teclado("mostrar"); else teclado("esconder"); }

/* "https://host:porta/xxx" -> host e porta */
static void separa(const char *s, char *host, size_t nh, char *porta, size_t np) {
    const char *p = strstr(s, "://"); p = p ? p + 3 : s;
    snprintf(host, nh, "%s", p); host[strcspn(host, "/")] = 0;
    char *dp = strrchr(host, ':'); snprintf(porta, np, "443");
    if (dp) { snprintf(porta, np, "%s", dp + 1); *dp = 0; }
}
static void sh_quote(char *o, size_t n, const char *s) {   /* '...' seguro para o sh */
    size_t k = 0; if (k < n - 1) o[k++] = '\'';
    for (; *s && k < n - 6; s++) { if (*s == '\'') { memcpy(o + k, "'\\''", 4); k += 4; } else o[k++] = *s; }
    o[k++] = '\''; o[k] = 0;
}
static void conectar(void) {
    if (filho) return;
    if (!campo_v[0][0] || !campo_v[1][0] || !campo_v[2][0]) { snprintf(msg, sizeof msg, "%s", _("Preencha servidor, usuário e senha (o código 2FA é opcional).")); return; }
    char host[120], porta[16], qh[260], qp[40], qu[340], c[700];
    separa(campo_v[0], host, sizeof host, porta, sizeof porta);
    sh_quote(qh, sizeof qh, host); sh_quote(qp, sizeof qp, porta); sh_quote(qu, sizeof qu, campo_v[1]);
    snprintf(c, sizeof c, "vpn salvar %s %s %s", qh, qp, qu); est_sistema(c);
    int pin[2], pout[2]; if (pipe(pin) || pipe(pout)) return;
    filho = fork();
    if (filho == 0) {
        dup2(pin[0], 0); dup2(pout[1], 1); dup2(pout[1], 2);
        /* fecha TODO o resto (as pontas originais do pipe e a conexão com o X): o openfortivpn e o pppd ficam
           rodando e herdavam a ponta de escrita, o pipe nunca fechava e o app ficava "conectando" para sempre
           com a VPN já conectada (29/11) */
        for (int f = 3; f < 1024; f++) close(f);
        setsid(); execlp("vpn", "vpn", "ligar", (char *)NULL); _exit(127);
    }
    close(pin[0]); close(pout[1]);
    if (write(pin[1], campo_v[2], strlen(campo_v[2])) < 0 || write(pin[1], "\n", 1) < 0 ||
        write(pin[1], campo_v[3], strlen(campo_v[3])) < 0 || write(pin[1], "\n", 1) < 0) { }
    close(pin[1]);
    fd_filho = pout[0]; fcntl(fd_filho, F_SETFL, O_NONBLOCK); nbuf = 0;
    snprintf(estado, sizeof estado, "conectando"); cert[0] = 0;
    snprintf(msg, sizeof msg, campo_v[3][0] ? _("Conectando com o código 2FA…") : _("Se o FortiGate usa FortiToken, aprove a notificação no celular."));
    foca(-1);
}
static void fim_filho(void) {
    buf_filho[nbuf] = 0; close(fd_filho); fd_filho = -1;
    int st; waitpid(filho, &st, 0); filho = 0;
    char *l = strrchr(buf_filho, '\n'); while (l && l > buf_filho && !l[1]) { *l = 0; l = strrchr(buf_filho, '\n'); }
    const char *u = l ? l + 1 : buf_filho;
    memset(campo_v[3], 0, sizeof campo_v[3]);   /* código 2FA vale uma vez */
    if (!strncmp(u, "OK", 2)) { memset(campo_v[2], 0, sizeof campo_v[2]); sair_em = time(NULL) + 2;
        snprintf(msg, sizeof msg, "%s", _("Conectada. A VPN continua em segundo plano (cadeado na barra; toque nele para desligar).")); }
    else if (!strncmp(u, "CERT ", 5)) { snprintf(cert, sizeof cert, "%.64s", u + 5); snprintf(msg, sizeof msg, "%s", _("O servidor usa um certificado próprio.")); }
    else snprintf(msg, sizeof msg, "%s", !strncmp(u, "ERRO ", 5) ? _(u + 5) : (u[0] ? _(u) : _("Não conectou.")));
    atualiza_estado();
}
/* ---- desenho ---- */
static void caixa(double x, double y, double w, double h, int i) {
    est_cartao(cr, x, y, w, h, 0);
    if (foco == i) { est_cor(cr, T.destaque, 1); cairo_set_line_width(cr, 3); est_ret(cr, x + 1.5, y + 1.5, w - 3, h - 3, 13); cairo_stroke(cr); }
    char mostra[200];
    if (i == 2 && !est_ver_senha) { size_t n = strlen(campo_v[2]);   /* senha mascarada (o código 2FA aparece) */ mostra[0] = 0; for (size_t k = 0; k < n && k < 40; k++) strcat(mostra, "•"); }
    else snprintf(mostra, sizeof mostra, "%s", campo_v[i]);
    if (!mostra[0] && foco != i) { est_cor(cr, T.texto2, 0.7); est_texto(cr, i == 0 ? "ex.: https://vpn.exemplo.com:8443" : i == 1 ? "seu usuário" : i == 2 ? "a senha não é gravada" : "opcional (FortiToken)", x + 14, y + h / 2 + 6, 15, 0, 0, w - 28); }
    else { if (foco == i) est_mt_campo(cr, mostra, NULL, x + 14, y + h / 2 + 6, 17, i == 2 ? w - 2 * h - 14 : w - 40, y + 10, h - 20);   /* seleção (Selecionar 2.1) */
           est_cor(cr, T.texto, 1); double lw = est_texto(cr, mostra, x + 14, y + h / 2 + 6, 17, 0, 0, i == 2 ? w - 2 * h - 14 : w - 40);
           if (foco == i) { est_cor(cr, T.destaque, 1); cairo_rectangle(cr, x + 16 + lw, y + 12, 2, h - 24); cairo_fill(cr); } }
    zona(x, y, w, h, 10 + i);
    if (i == 2) { est_olho(cr, x + w - h, y + 4, h - 8); zona(x + w - h, y, h, h, 50); }   /* 👁 mostrar a senha */
    if (i == 2 && est_tem_senhas()) { est_chave(cr, x + w - 2 * h, y + 4, h - 8); zona(x + w - 2 * h, y, h, h, 51); }   /* 🔑 do Senhas */
}
static void desenha(void) {
    if (idioma_confere() && d) est_janela_app(d, win, _("VPN Fortinet"), "vpn-fortinet");   /* idioma trocado ao vivo */
    cairo_push_group(cr); zonas_limpa(); tema_carrega(); est_fundo(cr, W, H);
    int lig = !strncmp(estado, "ligada", 6), conectando = filho || !strcmp(estado, "conectando");
    double m = 14;
    if (cert[0]) {   /* pergunta do certificado */
        /* F6 (24/12): a explicação quebra em linhas e a impressão digital vira 4 linhas de 16 quando 32 não cabem */
        est_cor(cr, T.texto, 1); est_rotulo(cr, _("Certificado próprio do servidor"), m, 40, W - 2 * m, 18, 1, 0);
        const char *expl = _("Confira a impressão digital (SHA256) com a do seu FortiGate:");
        double yy = 68, k = EST_FONTE > 1 ? EST_FONTE : 1;
        est_cor(cr, T.texto2, 1);
        if (est_mede(cr, expl, 13, 0) <= W - 2 * m) est_texto(cr, expl, m, yy, 13, 0, 0, W - 2 * m);
        else yy += est_texto_caixa(cr, expl, m, yy - 13 * EST_FONTE * 0.95, W - 2 * m, 13, 0, 3, 0) - est_entrelinha(13);
        char a[40], b[40]; snprintf(a, sizeof a, "%.32s", cert); snprintf(b, sizeof b, "%.32s", cert + 32);
        est_cor(cr, T.texto, 1); yy += 32 * k;
        if (est_mede(cr, a, 16, 1) <= W - 2 * m) { est_texto(cr, a, m, yy, 16, 1, 0, W - 2 * m); est_texto(cr, b, m, yy + 24 * k, 16, 1, 0, W - 2 * m); yy += 24 * k; }
        else for (int q = 0; q < 4; q++) { char p16[20]; snprintf(p16, sizeof p16, "%.16s", cert + 16 * q); est_texto(cr, p16, m, yy, 16, 1, 0, W - 2 * m); if (q < 3) yy += 24 * k; }
        double bw = (W - 3 * m) / 2, by = H - 76 < 150 ? 150 : H - 76; if (by < yy + 16) by = yy + 16;
        est_botao(cr, m, by, bw, 60, _("Confiar e conectar"), T.ok, 17); zona(m, by, bw, 60, 20);
        est_botao(cr, 2 * m + bw, by, bw, 60, _("Cancelar"), T.perigo, 17); zona(2 * m + bw, by, bw, 60, 21);
        cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d); return;
    }
    if (foco >= 0) {   /* editando: só o campo ativo, no alto (o teclado virtual cobre a metade de baixo) */
        est_cor(cr, T.texto2, 1); est_rotulo(cr, _(ROT[foco]), m, 26, W - 2 * m, 14, 1, 0);
        caixa(m, 36, W - 2 * m, 58, foco);
        double bw = (W - 3 * m) / 2;
        est_botao(cr, m, 106, bw, 52, foco < NC - 1 ? _("Próximo") : _("Pronto"), T.destaque, 16); zona(m, 106, bw, 52, 30);
        est_botao(cr, 2 * m + bw, 106, bw, 52, _("Conectar"), T.ok, 16); zona(2 * m + bw, 106, bw, 52, 31);
        est_mt_desenha(cr, W, H);
        cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d); return;
    }
    /* estado */
    est_cartao(cr, m, m, W - 2 * m, 58, 0);
    const char *cor = lig ? T.ok : conectando ? "#d4a017" : T.texto2;
    est_cor(cr, cor, 1); cairo_arc(cr, m + 28, m + 29, 10, 0, 2 * M_PI); cairo_fill(cr);
    char e[200]; if (lig) snprintf(e, sizeof e, _("Conectada  ·  IP na VPN %s"), estado + 7); else snprintf(e, sizeof e, "%s", conectando ? _("Conectando…") : _("Desligada"));
    est_cor(cr, T.texto, 1); est_rotulo(cr, e, m + 50, m + 36, W - 2 * m - 70, 18, 1, 0);
    /* campos (F6: a coluna dos rótulos cresce com o texto acima de 100%) */
    double y = m + 72, lw = 110 * (EST_FONTE > 1 ? EST_FONTE : 1);
    for (int i = 0; i < NC; i++) {
        est_cor(cr, T.texto2, 1); est_rotulo(cr, _(ROT[i]), m + 4, y + 31, lw - 8, 14, 1, 0);
        caixa(m + lw, y, W - 2 * m - lw, 50, i); y += 58;
    }
    /* botão principal */
    double by = y + 4, bh = H - by - 34; if (bh > 64) bh = 64; if (bh < 48) bh = 48;
    if (lig || conectando) { est_botao(cr, m, by, W - 2 * m, bh, conectando && !lig ? _("Cancelar") : _("Desconectar"), T.perigo, 18); zona(m, by, W - 2 * m, bh, 40); }
    else { est_botao(cr, m, by, W - 2 * m, bh, _("Conectar"), T.ok, 18); zona(m, by, W - 2 * m, bh, 41); }
    if (msg[0]) {   /* F6: mensagem longa quebra em linhas (até onde a janela deixa; a última com "…") */
        est_cor(cr, T.texto2, 1);
        if (est_mede(cr, msg, 13, 0) <= W - 2 * m - 8) est_texto(cr, msg, m + 4, by + bh + 22, 13, 0, 0, W - 2 * m);
        else { int ml = (int)((H - by - bh - 6) / est_entrelinha(13)); est_texto_caixa(cr, msg, m + 4, by + bh + 6, W - 2 * m - 8, 13, 0, ml < 1 ? 1 : ml, 0); }
    }
    est_mt_desenha(cr, W, H);
    cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d);
}
static void toque(int z) {
    if (est_mt.aberto) { if (foco >= 0) est_mt_toque(z, d, win, campo_v[foco], sizeof campo_v[0]); else est_mt.aberto = 0; return; }
    if (z == 50) { est_ver_senha = !est_ver_senha; return; }
    if (z == 51) { if (est_senha_do_cofre(d, win, campo_v[2], sizeof campo_v[2])) est_mt.tudo = 0; return; }
    if (z >= 10 && z < 10 + NC) { if (foco != z - 10) est_mt.tudo = 0; foca(z - 10); return; }
    switch (z) {
    case 20: { char q[100], c[140]; sh_quote(q, sizeof q, cert); snprintf(c, sizeof c, "vpn confiar %s", q); est_sistema(c); cert[0] = 0; conectar(); break; }
    case 21: cert[0] = 0; memset(campo_v[2], 0, sizeof campo_v[2]); memset(campo_v[3], 0, sizeof campo_v[3]); msg[0] = 0; break;
    case 30: foca(foco < NC - 1 ? foco + 1 : -1); break;
    case 31: case 41: conectar(); break;
    case 40: if (filho) { kill(-filho, SIGTERM); kill(filho, SIGTERM); }
             est_sistema("killall openfortivpn 2>/dev/null"); snprintf(msg, sizeof msg, "%s", _("VPN desligada.")); atualiza_estado(); break;
    default: if (foco >= 0) foca(-1);
    }
}
int main(void) {
    EST_TEXTO_RESPONSIVO = 1;   /* F6 (24/12): rótulos com limite → curta/piso/"…" */
    if (getenv("VPN_PNG")) {   /* F6 (24/12): prévia sem X; VPN_W/_H; VPN_TELA 0 = campos, 1 = editando, 2 = certificado */
        tema_carrega(); idioma_inicia("vpn-fortinet");
        if (getenv("VPN_W")) W = atoi(getenv("VPN_W"));
        if (getenv("VPN_H")) H = atoi(getenv("VPN_H"));
        int t = getenv("VPN_TELA") ? atoi(getenv("VPN_TELA")) : 0;
        snprintf(campo_v[0], sizeof campo_v[0], "vpn.exemplo.com.br:10443"); snprintf(campo_v[1], sizeof campo_v[1], "maria.santos");
        snprintf(campo_v[2], sizeof campo_v[2], "segredo123");
        snprintf(msg, sizeof msg, "%s", _("o FortiGate não respondeu à autenticação: se usa FortiToken, aprove a notificação no celular (ou digite o código)"));
        if (t == 1) foco = 1;
        if (t == 2) snprintf(cert, sizeof cert, "%s", "3f8a1c0b9e7d6a5f4e3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7");
        sup = cairo_image_surface_create(CAIRO_FORMAT_RGB24, W, H); cr = cairo_create(sup);
        desenha(); cairo_surface_write_to_png(sup, getenv("VPN_PNG")); return 0;
    }
    if (!(d = XOpenDisplay(NULL))) return 1;
    tema_carrega();   /* antes de qualquer desenho (lição de 08/12) */
    if (est_ja_aberto(d, "vpn-fortinet")) return 0;
    idioma_inicia("vpn-fortinet");
    scr = DefaultScreen(d); W = DisplayWidth(d, scr); H = DisplayHeight(d, scr);
    win = XCreateSimpleWindow(d, RootWindow(d, scr), 0, 0, W, H, 0, 0, BlackPixel(d, scr));
    est_janela_app(d, win, _("VPN Fortinet"), "vpn-fortinet");
    XSelectInput(d, win, ExposureMask | ButtonPressMask | ButtonReleaseMask | StructureNotifyMask | KeyPressMask);
    XMapRaised(d, win); est_mt_liga(d, win, desenha);
    sup = cairo_xlib_surface_create(d, win, DefaultVisual(d, scr), W, H); cr = cairo_create(sup);
    carrega_conf(); atualiza_estado();
    int alvo = -1, tique = 0; XEvent e;
    for (;;) {
        while (!XPending(d)) {
            fd_set fs; FD_ZERO(&fs); FD_SET(ConnectionNumber(d), &fs); int mx = ConnectionNumber(d);
            if (fd_filho >= 0) { FD_SET(fd_filho, &fs); if (fd_filho > mx) mx = fd_filho; }
            struct timeval tv = {1, 0};
            int r = select(mx + 1, &fs, NULL, NULL, &tv);
            if (fd_filho >= 0 && (r > 0 && FD_ISSET(fd_filho, &fs))) {
                int k = read(fd_filho, buf_filho + nbuf, sizeof buf_filho - 1 - nbuf);
                if (k > 0) nbuf += k; else if (k == 0) { fim_filho(); desenha(); }
            }
            if (sair_em && time(NULL) >= sair_em) goto fim;
            if (r == 0 && ++tique % 3 == 0) { char ant[160]; snprintf(ant, sizeof ant, "%s", estado); atualiza_estado(); if (strcmp(ant, estado)) desenha(); }
        }
        XNextEvent(d, &e);
        if (est_pediu_fechar(&e)) break;
        if (e.type == Expose && e.xexpose.count == 0) desenha();
        else if (e.type == ConfigureNotify && (e.xconfigure.width != W || e.xconfigure.height != H)) {
            W = e.xconfigure.width; H = e.xconfigure.height; cairo_xlib_surface_set_size(sup, W, H); desenha();
        } else if (e.type == KeyPress) {
            char b[16] = ""; KeySym k; int n = est_lookup(&e.xkey, b, sizeof b - 1, &k);
            if (k == XK_Escape) { foca(-1); }
            else if (foco >= 0) {
                char *v = campo_v[foco]; size_t l = strlen(v);
                if (est_tecla_colar(&e.xkey)) est_mt_cola(d, win, v, sizeof campo_v[0]);   /* tecla "Colar" */
                else if (k == XK_BackSpace && est_mt_substitui(v)) { }   /* tudo selecionado: ⌫ apaga tudo */
                else if (k == XK_BackSpace) { while (l && (v[l - 1] & 0xC0) == 0x80) v[--l] = 0; if (l) v[--l] = 0; }
                else if (k == XK_Return || k == XK_KP_Enter || k == XK_Tab) { if (foco < NC - 1) foca(foco + 1); else conectar(); }
                else if (n > 0 && (unsigned char)b[0] >= 32 && l + n < sizeof campo_v[0] - 1) { if (est_mt_substitui(v)) l = strlen(v); memcpy(v + l, b, n); v[l + n] = 0; }
            }
            desenha();
        } else if (e.type == ButtonPress && e.xbutton.button == 3) {   /* segurar o dedo num campo: Copiar/Colar/Selecionar tudo */
            int z = zona_em(e.xbutton.x, e.xbutton.y);
            if (!est_mt.aberto && z >= 10 && z < 10 + NC) { if (foco != z - 10) { est_mt.tudo = 0; foca(z - 10); desenha(); }
                est_mt_abre(e.xbutton.x, e.xbutton.y, foco == 2); desenha(); alvo = -2; }
        } else if (e.type == ButtonPress && e.xbutton.button == 1) {
            if (est_mt_aperta(e.xbutton.x, e.xbutton.y)) { alvo = -2; continue; }   /* arrastou uma alça da seleção */
            alvo = zona_em(e.xbutton.x, e.xbutton.y); est_realca(cr, sup, e.xbutton.x, e.xbutton.y); XFlush(d);
        } else if (e.type == ButtonRelease && e.xbutton.button == 1) {
            int z = zona_em(e.xbutton.x, e.xbutton.y);
            if (alvo == -2) { alvo = -1; continue; }   /* soltar o dedo depois de abrir o menu: não é toque */
            if (z == alvo || (est_mt.aberto && alvo != z)) toque(z); desenha();
        }
    }
fim:
    memset(campo_v[2], 0, sizeof campo_v[2]); memset(campo_v[3], 0, sizeof campo_v[3]);
    if (foco >= 0) teclado("esconder");
    return 0;
}
