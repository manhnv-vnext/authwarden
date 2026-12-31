import { isBundled } from '../../utils/fileContext.js';
import { scanAdonis } from './adonis.js';
import { scanAspnet } from './aspnet.js';
import { scanConvex, scanFirebaseFunctions, scanSupabaseFunctions } from './cloudFunctions.js';
import { scanDecoratorControllers } from './decoratorControllers.js';
import { scanDjangoNinja } from './djangoNinja.js';
import { scanGo } from './go.js';
import { scanElysia } from './elysia.js';
import { scanHapi } from './hapi.js';
import { scanHonoKoa } from './honoKoa.js';
import { scanHttp4k } from './http4k.js';
import { scanJavalin } from './javalin.js';
import { scanJaxrs } from './jaxrs.js';
import { scanVertx } from './vertx.js';
import { scanServlets } from './jvmServlets.js';
import { scanKtor } from './ktor.js';
import { scanSpring } from './spring.js';
import { scanLaravel } from './laravel.js';
import { scanMicronaut } from './micronaut.js';
import { scanNest } from './nest.js';
import { scanTanstackStart } from './tanstackStart.js';
import { scanOrpc } from './orpc.js';
import { scanTrpc } from './trpc.js';
import { scanGraphql } from './graphql.js';
import { scanNitro } from './nitro.js';
import { scanPhoenix } from './phoenix.js';
import { scanPyRoutes } from './pyRoutes.js';
import { scanPyramid } from './pyramid.js';
import { scanFlaskAppBuilder } from './flaskAppBuilder.js';
import { scanRack } from './rack.js';
import { scanRails } from './rails.js';
import { scanRemix } from './remix.js';
import { scanRust } from './rust.js';
import { scanSvelteKit } from './sveltekit.js';
import { scanSymfony } from './symfony.js';
import { scanWordpress } from './wordpress.js';
import { scanSlim } from './slim.js';
import { scanBun } from './bun.js';
import { scanFileServers } from './fileServers.js';
import { scanCodeigniter } from './codeigniter.js';
import { scanYii } from './yii.js';
import { scanCakephp } from './cakephp.js';
import { scanLaminas } from './laminas.js';
import { scanMezzio } from './mezzio.js';
import { scanThinkphp } from './thinkphp.js';
import { scanSails } from './sails.js';
import { scanFeathers } from './feathers.js';
import { scanMoleculer } from './moleculer.js';
import { scanEgg } from './egg.js';

/**
 * Engines for one framework each. An engine takes (files, ctx), adds its routes to ctx.routes and returns
 * its findings; see report.js. It adds every file whose routes it has read to ctx.routedFiles, so
 * that the readers in apiAuthScanner.js do not read them a second time.
 */
const ENGINES = [scanHonoKoa, scanElysia, scanBun, scanAdonis, scanHapi, scanNest, scanDecoratorControllers, scanTrpc, scanOrpc, scanGraphql, scanSvelteKit, scanNitro, scanFileServers, scanConvex, scanFirebaseFunctions, scanSupabaseFunctions, scanRemix, scanTanstackStart, scanDjangoNinja, scanPyRoutes, scanPyramid, scanFlaskAppBuilder, scanGo, scanLaravel, scanSymfony, scanWordpress, scanSlim, scanCodeigniter, scanYii, scanCakephp, scanLaminas, scanMezzio, scanThinkphp, scanSails, scanFeathers, scanMoleculer, scanEgg, scanRails, scanRack, scanRust, scanPhoenix, scanKtor, scanSpring, scanJaxrs, scanMicronaut, scanJavalin, scanVertx, scanHttp4k, scanServlets, scanAspnet];

export function scanFrameworks(files, ctx) {
  ctx.routedFiles = ctx.routedFiles || new Set();
  ctx.mountFiles = ctx.mountFiles || new Map(); // file that serves the routes of an engine -> name of the framework
  files = files.filter(f => !isBundled(f));
  return ENGINES.flatMap(engine => {
    const before = ctx.routes?.length || 0;
    try {
      return engine(files, ctx);
    } catch (err) {
      // Code no engine has seen before must not end the scan, and must not look like a clean result either
      if (process.env.AUTHWARDEN_DEBUG) throw err;
      (ctx.failed ||= []).push({ engine: engine.name.replace(/^scan/, ''), message: String(err?.message || err), routes: (ctx.routes?.length || 0) - before });
      return [];
    }
  });
}
