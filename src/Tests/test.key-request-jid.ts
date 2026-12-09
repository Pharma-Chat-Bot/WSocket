import { SignalRepository } from '../Types'
import { Curve } from '../Utils/crypto'
import { convertlidDevice, toKeyRequestJid } from '../Utils/messages'
import { parseAndInjectE2ESessions } from '../Utils/signal'
import { BinaryNode, jidDecode } from '../WABinary'

const ME_PN = '556481001078@s.whatsapp.net'
const ME_LID = '98905362575514@lid'
const CONTACT_LID = '214285145878634@lid'

const signalAddress = (jid: string) => {
	const { user, device } = jidDecode(jid)!
	return `${user}.${device || 0}`
}

const uint = (value: number, length: number) => {
	const buffer = Buffer.alloc(length)
	buffer.writeUIntBE(value, 0, length)
	return buffer
}

const makeKeyNode = (tag: string, id: number): BinaryNode => ({
	tag,
	attrs: {},
	content: [
		{ tag: 'id', attrs: {}, content: uint(id, 3) },
		{ tag: 'value', attrs: {}, content: Buffer.from(Curve.generateKeyPair().public) },
		{ tag: 'signature', attrs: {}, content: Buffer.alloc(64, id) }
	]
})

const makeKeyResponse = (jids: string[]): BinaryNode => ({
	tag: 'iq',
	attrs: { type: 'result' },
	content: [
		{
			tag: 'list',
			attrs: {},
			content: jids.map((jid, index) => ({
				tag: 'user',
				attrs: { jid },
				content: [
					{ tag: 'registration', attrs: {}, content: uint(index + 1, 4) },
					{ tag: 'identity', attrs: {}, content: Buffer.from(Curve.generateKeyPair().public) },
					makeKeyNode('skey', index + 1),
					makeKeyNode('key', index + 100)
				]
			}))
		}
	]
})

describe('pedido de chaves por LID', () => {
	it('troca o aparelho do contato pelo LID do contato', () => {
		expect(toKeyRequestJid('556492496289:37@s.whatsapp.net', CONTACT_LID, ME_PN, ME_LID)).toBe('214285145878634:37@lid')
		expect(toKeyRequestJid('556492496289@s.whatsapp.net', CONTACT_LID, ME_PN, ME_LID)).toBe('214285145878634@lid')
	})

	it('troca o aparelho do remetente pelo LID do remetente', () => {
		expect(toKeyRequestJid('556481001078:2@s.whatsapp.net', CONTACT_LID, ME_PN, ME_LID)).toBe('98905362575514:2@lid')
	})

	it('mantém o número quando o LID não é conhecido', () => {
		expect(toKeyRequestJid('556492496289:37@s.whatsapp.net', undefined, ME_PN, ME_LID)).toBe(
			'556492496289:37@s.whatsapp.net'
		)
		expect(toKeyRequestJid('556481001078:2@s.whatsapp.net', CONTACT_LID, ME_PN, undefined)).toBe(
			'556481001078:2@s.whatsapp.net'
		)
	})

	it('não altera jid que já é LID ou que não é de usuário', () => {
		expect(toKeyRequestJid('214285145878634:40@lid', CONTACT_LID, ME_PN, ME_LID)).toBe('214285145878634:40@lid')
		expect(toKeyRequestJid('120363000000000000@g.us', CONTACT_LID, ME_PN, ME_LID)).toBe('120363000000000000@g.us')
	})

	it('grava cada sessão no mesmo endereço que a cifragem usa', async () => {
		const requested = [
			'556492496289@s.whatsapp.net',
			'556492496289:37@s.whatsapp.net',
			'556481001078@s.whatsapp.net',
			'556481001078:2@s.whatsapp.net'
		]
		const injected: string[] = []
		const repository = {
			injectE2ESession: async ({ jid }: { jid: string }) => {
				injected.push(signalAddress(jid))
			}
		} as unknown as SignalRepository

		const response = makeKeyResponse(requested.map(jid => toKeyRequestJid(jid, CONTACT_LID, ME_PN, ME_LID)))
		await parseAndInjectE2ESessions(response, repository, CONTACT_LID, ME_PN, ME_LID)

		const encryptAddresses = requested.map(jid => signalAddress(convertlidDevice(jid, CONTACT_LID, ME_PN, ME_LID)))
		expect([...injected].sort()).toEqual([...encryptAddresses].sort())
		expect(injected).toContain('98905362575514.2')
		expect(injected).toContain('214285145878634.37')
	})
})
