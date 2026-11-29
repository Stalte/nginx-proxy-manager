import { migrate as logger } from "../logger.js";

const migrateName = "sentinel_body";

/**
 * Migrate
 *
 * Request body inspection per proxy host: off, log or block, and the largest body that
 * is inspected.
 *
 * @param   {Object} knex
 * @returns {Promise}
 */
const up = (knex) => {
	logger.info(`[${migrateName}] Migrating Up...`);

	return knex.schema
		.table("sentinel_host", (table) => {
			table.string("body", 8).notNull().defaultTo("off");
			table.integer("body_max_kb").notNull().unsigned().defaultTo(1024);
		})
		.then(() => {
			logger.info(`[${migrateName}] sentinel_host Table altered`);
		});
};

/**
 * Undo Migrate
 *
 * @param   {Object} knex
 * @returns {Promise}
 */
const down = (knex) => {
	logger.info(`[${migrateName}] Migrating Down...`);

	return knex.schema
		.table("sentinel_host", (table) => {
			table.dropColumn("body");
			table.dropColumn("body_max_kb");
		})
		.then(() => {
			logger.info(`[${migrateName}] sentinel_host Table altered`);
		});
};

export { down, up };
